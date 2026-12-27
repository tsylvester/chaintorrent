//! Unit tests covering `MacosPlatformPathsSettingsError` `Display`, `Error::source`, and `Send + Sync + 'static` contracts for [`super`].

use std::error::Error;

use platform_paths_port::declaration::{
    MAX_DISCOVERY_RETRY_ATTEMPTS, MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES,
    PlatformPathsDeclarationError, PlatformPathsTransientFailureClass, StoreRootKind,
};

use super::{
    MacosCallBoundsKey, MacosOverridePathRejectionReason, MacosPlatformPathsSettingsDomain,
    MacosPlatformPathsSettingsError, MacosSettingsTopLevelKey,
};

fn assert_error_is_send_sync_static<E: Error + Send + Sync + 'static>() {}

// Covers: XA-01, SI-03, SI-05, ST-02, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
// Contract: Every MacosPlatformPathsSettingsError variant is Send + Sync + 'static, formats a non-empty secret-free Display message using canonical names, and exposes Error::source only for wrapped PlatformPathsDeclarationError variants.
// Arrange: One instance of every MacosPlatformPathsSettingsError variant including wrapped InvalidPathByteLimit and InvalidCallBounds errors.
// Act: Format each variant via Display and query Error::source with downcast_ref::<PlatformPathsDeclarationError>.
// Assert: All variants produce non-empty Display output, wrapped variants expose Some(inner) via Error::source, and all local variants return None.
#[test]
fn settings_error_display_and_source_cover_all_variants_secret_free() {
    // Arrange
    assert_error_is_send_sync_static::<MacosPlatformPathsSettingsError>();
    let limit_err = PlatformPathsDeclarationError::PathBytesOutOfBounds {
        max_path_bytes: 4_u16,
        min_allowed: MIN_STORE_ROOT_PATH_BYTES,
        max_allowed: MAX_STORE_ROOT_PATH_BYTES,
    };
    let bounds_err = PlatformPathsDeclarationError::RetryAttemptsExceedMaximum {
        max_retry_attempts: 9_u8,
        max_allowed: MAX_DISCOVERY_RETRY_ATTEMPTS,
    };
    let variants = [
        MacosPlatformPathsSettingsError::UnknownIdentifierName {
            domain: MacosPlatformPathsSettingsDomain::TopLevelKey,
        },
        MacosPlatformPathsSettingsError::UnknownWireCode {
            domain: MacosPlatformPathsSettingsDomain::CallBoundsKey,
            wire_code: 99_u8,
        },
        MacosPlatformPathsSettingsError::JsonDocumentBytesExceedLimit {
            actual_bytes: 20_000,
            max_allowed: 16_384,
        },
        MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit { max_allowed: 4 },
        MacosPlatformPathsSettingsError::JsonDocumentNodesExceedLimit { max_allowed: 64 },
        MacosPlatformPathsSettingsError::JsonObjectKeysExceedLimit {
            actual_keys: 17,
            max_allowed: 16,
        },
        MacosPlatformPathsSettingsError::JsonStringBytesExceedLimit {
            actual_bytes: 5_000,
            max_allowed: 4_096,
        },
        MacosPlatformPathsSettingsError::JsonArrayLengthExceedsLimit {
            actual_len: 9,
            max_allowed: 8,
        },
        MacosPlatformPathsSettingsError::InvalidJsonSyntax,
        MacosPlatformPathsSettingsError::RootDocumentMustBeObject,
        MacosPlatformPathsSettingsError::UnknownTopLevelKey,
        MacosPlatformPathsSettingsError::MissingSchemaVersion,
        MacosPlatformPathsSettingsError::UnsupportedSchemaVersion {
            schema_version: 2,
            supported_version: 1,
        },
        MacosPlatformPathsSettingsError::InvalidFieldType {
            key: MacosSettingsTopLevelKey::SchemaVersion,
        },
        MacosPlatformPathsSettingsError::UnknownCallBoundsKey,
        MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType {
            key: MacosCallBoundsKey::DeadlineMillis,
        },
        MacosPlatformPathsSettingsError::UnknownTransientFailureClassName,
        MacosPlatformPathsSettingsError::DuplicateTransientFailureClass {
            failure_class: PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy,
        },
        MacosPlatformPathsSettingsError::UnknownStoreRootKey,
        MacosPlatformPathsSettingsError::InvalidStoreRootOverrideValueType {
            store_root: StoreRootKind::Config,
        },
        MacosPlatformPathsSettingsError::InvalidPathByteLimit(limit_err),
        MacosPlatformPathsSettingsError::InvalidCallBounds(bounds_err),
        MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath {
            store_root: StoreRootKind::CiphertextStore,
            reason: MacosOverridePathRejectionReason::ContainsNulByte,
        },
        MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides {
            first_root: StoreRootKind::Config,
            second_root: StoreRootKind::Temporary,
        },
        MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides {
            ancestor_root: StoreRootKind::Config,
            descendant_root: StoreRootKind::PlaintextCas,
        },
    ];

    // Act
    let inspected: Vec<_> = variants
        .iter()
        .map(|err| {
            let rendered = err.to_string();
            let recovered = err
                .source()
                .and_then(|src| src.downcast_ref::<PlatformPathsDeclarationError>());
            (err, rendered, recovered)
        })
        .collect();

    // Assert
    for (err, rendered, recovered) in inspected {
        assert!(!rendered.is_empty());
        match err {
            MacosPlatformPathsSettingsError::InvalidPathByteLimit(inner)
            | MacosPlatformPathsSettingsError::InvalidCallBounds(inner) => {
                assert_eq!(recovered, Some(inner));
            }
            MacosPlatformPathsSettingsError::UnknownIdentifierName { .. }
            | MacosPlatformPathsSettingsError::UnknownWireCode { .. }
            | MacosPlatformPathsSettingsError::JsonDocumentBytesExceedLimit { .. }
            | MacosPlatformPathsSettingsError::JsonDocumentDepthExceedsLimit { .. }
            | MacosPlatformPathsSettingsError::JsonDocumentNodesExceedLimit { .. }
            | MacosPlatformPathsSettingsError::JsonObjectKeysExceedLimit { .. }
            | MacosPlatformPathsSettingsError::JsonStringBytesExceedLimit { .. }
            | MacosPlatformPathsSettingsError::JsonArrayLengthExceedsLimit { .. }
            | MacosPlatformPathsSettingsError::InvalidJsonSyntax
            | MacosPlatformPathsSettingsError::RootDocumentMustBeObject
            | MacosPlatformPathsSettingsError::UnknownTopLevelKey
            | MacosPlatformPathsSettingsError::MissingSchemaVersion
            | MacosPlatformPathsSettingsError::UnsupportedSchemaVersion { .. }
            | MacosPlatformPathsSettingsError::InvalidFieldType { .. }
            | MacosPlatformPathsSettingsError::UnknownCallBoundsKey
            | MacosPlatformPathsSettingsError::InvalidCallBoundsFieldType { .. }
            | MacosPlatformPathsSettingsError::UnknownTransientFailureClassName
            | MacosPlatformPathsSettingsError::DuplicateTransientFailureClass { .. }
            | MacosPlatformPathsSettingsError::UnknownStoreRootKey
            | MacosPlatformPathsSettingsError::InvalidStoreRootOverrideValueType { .. }
            | MacosPlatformPathsSettingsError::InvalidStoreRootOverridePath { .. }
            | MacosPlatformPathsSettingsError::CoincidingStoreRootOverrides { .. }
            | MacosPlatformPathsSettingsError::OverlappingStoreRootOverrides { .. } => {
                assert!(err.source().is_none());
            }
        }
    }
} // settings_error_display_and_source_cover_all_variants_secret_free
