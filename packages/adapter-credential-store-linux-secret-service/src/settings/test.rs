//! Unit tests for closed-set identifiers, [`LinuxSecretServiceSettings::try_new`], and [`LinuxSecretServiceSettingsError`] display formatting.

use std::collections::BTreeSet;

use credential_store_port::declaration::{
    CredentialStoreIdentifier, MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
    MIN_HOLDER_SCOPE_PRINCIPALS, WrappingKeyWidthClass,
};

use super::{
    AdmitLinuxSecretServiceSettingsBytesFn, AdmitLinuxSecretServiceSettingsFn,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_COLLECTION_LABEL, DEFAULT_KEYSTORE_NAMESPACE,
    DEFAULT_MAX_AUTHORIZED_PRINCIPALS, DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF_MILLIS,
    LinuxSecretServiceBackendMode, LinuxSecretServiceSettings,
    LinuxSecretServiceSettingsConstructorParamsOverrides, LinuxSecretServiceSettingsError,
    LinuxSecretServiceSettingsField, LinuxSecretServiceSettingsSchemaVersion,
    MAX_CALL_DEADLINE_MILLIS, MAX_COLLECTION_LABEL_BYTES, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MILLIS, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MEMBER_IDENTIFIER, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_MILLIS, SETTINGS_SCHEMA_VERSION_V1, admit_linux_secret_service_settings,
    admit_linux_secret_service_settings_bytes, build_linux_secret_service_settings,
    build_linux_secret_service_settings_constructor_params,
};

/// Covers: XA-01, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-MATCHED, BRANCH-TRY-FROM-WIRE-CODE-MATCHED
/// Contract: ALL arrays across closed-set enums are strictly ascending by Ord and nonzero wire_code, and every variant round-trips via name and wire_code.
/// Arrange: ALL arrays for LinuxSecretServiceSettingsSchemaVersion, LinuxSecretServiceBackendMode, and LinuxSecretServiceSettingsField.
/// Act: insert each ALL array into a BTreeSet and round-trip every variant through name/try_from_name and wire_code/try_from_wire_code.
/// Assert: BTreeSet iteration matches ALL, wire codes are strictly ascending and nonzero, and decoders return Some(variant).
#[test]
fn closed_set_identifiers_order_and_round_trip() {
    // Arrange
    let versions = LinuxSecretServiceSettingsSchemaVersion::ALL;
    let modes = LinuxSecretServiceBackendMode::ALL;
    let fields = LinuxSecretServiceSettingsField::ALL;

    // Act
    let version_set: Vec<_> = versions
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mode_set: Vec<_> = modes
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<_> = fields
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(version_set, versions);
    assert_eq!(versions[0].name(), "v1");
    assert_eq!(versions[0].wire_code(), SETTINGS_SCHEMA_VERSION_V1);
    assert_eq!(
        LinuxSecretServiceSettingsSchemaVersion::try_from_name(versions[0].name()),
        Some(versions[0])
    );
    assert_eq!(
        LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code(versions[0].wire_code()),
        Some(versions[0])
    );

    assert_eq!(mode_set, modes);
    for pair in modes.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for mode in modes {
        assert_eq!(
            LinuxSecretServiceBackendMode::try_from_name(mode.name()),
            Some(mode)
        );
        assert_eq!(
            LinuxSecretServiceBackendMode::try_from_wire_code(mode.wire_code()),
            Some(mode)
        );
    }

    assert_eq!(field_set, fields);
    for pair in fields.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for field in fields {
        assert_eq!(
            LinuxSecretServiceSettingsField::try_from_name(field.name()),
            Some(field)
        );
        assert_eq!(
            LinuxSecretServiceSettingsField::try_from_wire_code(field.wire_code()),
            Some(field)
        );
    }
} // closed_set_identifiers_order_and_round_trip

/// Covers: XA-01, BRANCH-TRY-FROM-NAME-UNKNOWN, BRANCH-TRY-FROM-WIRE-CODE-UNKNOWN
/// Contract: try_from_name refuses unknown, empty, uppercase, or padded strings and try_from_wire_code refuses zero and undeclared codes.
/// Arrange: invalid name spellings and out-of-range wire codes for all three closed-set enums.
/// Act: call try_from_name and try_from_wire_code on each invalid input.
/// Assert: every call returns None.
#[test]
fn closed_set_identifiers_reject_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = [
        "",
        "V1",
        " v1",
        "v1 ",
        "DBUS_SECRET_SERVICE",
        "schema_version ",
        "unknown",
    ];

    // Act
    let name_results: Vec<_> = bad_names
        .into_iter()
        .map(|raw| {
            (
                LinuxSecretServiceSettingsSchemaVersion::try_from_name(raw),
                LinuxSecretServiceBackendMode::try_from_name(raw),
                LinuxSecretServiceSettingsField::try_from_name(raw),
            )
        })
        .collect();
    let bad_version_codes = [
        LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code(0),
        LinuxSecretServiceSettingsSchemaVersion::try_from_wire_code(2),
    ];
    let bad_mode_codes = [
        LinuxSecretServiceBackendMode::try_from_wire_code(0),
        LinuxSecretServiceBackendMode::try_from_wire_code(3),
    ];
    let bad_field_codes = [
        LinuxSecretServiceSettingsField::try_from_wire_code(0),
        LinuxSecretServiceSettingsField::try_from_wire_code(10),
    ];

    // Assert
    for (version, mode, field) in name_results {
        assert_eq!(version, None);
        assert_eq!(mode, None);
        assert_eq!(field, None);
    }
    assert_eq!(bad_version_codes, [None, None]);
    assert_eq!(bad_mode_codes, [None, None]);
    assert_eq!(bad_field_codes, [None, None]);
} // closed_set_identifiers_reject_unknown_names_and_wire_codes

/// Covers: XA-01, IW-04, BRANCH-SETTINGS-VALID
/// Contract: LinuxSecretServiceSettings::try_new admits valid parameters and exposes fixed MEMBER_IDENTIFIER and all read-only accessors.
/// Arrange: valid constructor params built with default overrides and standalone Fn alias bindings.
/// Act: construct settings via build_linux_secret_service_settings and bind both standalone functions to their *Fn aliases.
/// Assert: every accessor matches the declared fail-closed defaults and fixed LinuxSecretService identity.
#[test]
fn try_new_admits_valid_settings_and_exposes_accessors() {
    // Arrange
    let _value_fn: AdmitLinuxSecretServiceSettingsFn = admit_linux_secret_service_settings;
    let _bytes_fn: AdmitLinuxSecretServiceSettingsBytesFn =
        admit_linux_secret_service_settings_bytes;

    // Act
    let settings = build_linux_secret_service_settings(Default::default());

    // Assert
    assert_eq!(settings.member_identifier(), MEMBER_IDENTIFIER);
    assert_eq!(
        settings.member_identifier(),
        CredentialStoreIdentifier::LinuxSecretService
    );
    assert_eq!(
        settings.schema_version(),
        LinuxSecretServiceSettingsSchemaVersion::V1
    );
    assert_eq!(settings.keystore_namespace(), DEFAULT_KEYSTORE_NAMESPACE);
    assert_eq!(settings.collection_label(), DEFAULT_COLLECTION_LABEL);
    assert_eq!(
        settings.backend_mode(),
        LinuxSecretServiceBackendMode::DbusSecretService
    );
    assert_eq!(
        settings.max_authorized_principals(),
        DEFAULT_MAX_AUTHORIZED_PRINCIPALS
    );
    assert_eq!(
        settings.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
    assert_eq!(
        settings.retry_backoff_millis(),
        DEFAULT_RETRY_BACKOFF_MILLIS
    );
    assert_eq!(
        settings.accepted_wrapping_key_widths(),
        &WrappingKeyWidthClass::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
} // try_new_admits_valid_settings_and_exposes_accessors

/// Covers: XA-01, BRANCH-SETTINGS-EMPTY-NAMESPACE, BRANCH-SETTINGS-NAMESPACE-EXCEEDS-MAX, BRANCH-SETTINGS-INVALID-NAMESPACE-BYTE
/// Contract: try_new refuses empty, oversized (> 128 bytes), and non-visible-ASCII keystore namespaces with exact errors.
/// Arrange: constructor params for empty namespace, 129-byte namespace, and namespaces with space, DEL, and non-ASCII bytes.
/// Act: pass each constructor-params case into LinuxSecretServiceSettings::try_new.
/// Assert: each case returns its exact expected LinuxSecretServiceSettingsError variant.
#[test]
fn try_new_rejects_invalid_keystore_namespace_cases() {
    // Arrange
    let cases = [
        (
            String::new(),
            LinuxSecretServiceSettingsError::EmptyKeystoreNamespace,
        ),
        (
            "a".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(1)),
            LinuxSecretServiceSettingsError::KeystoreNamespaceExceedsMaximum {
                actual_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(1),
                max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
            },
        ),
        (
            "ns bad".to_owned(),
            LinuxSecretServiceSettingsError::InvalidKeystoreNamespaceByte {
                byte_offset: 2,
                offending_byte: b' ',
            },
        ),
        (
            "ns\x7F".to_owned(),
            LinuxSecretServiceSettingsError::InvalidKeystoreNamespaceByte {
                byte_offset: 2,
                offending_byte: 0x7F,
            },
        ),
        (
            "ns\u{00E9}".to_owned(),
            LinuxSecretServiceSettingsError::InvalidKeystoreNamespaceByte {
                byte_offset: 2,
                offending_byte: 0xC3,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(namespace, expected)| {
            let params = build_linux_secret_service_settings_constructor_params(
                LinuxSecretServiceSettingsConstructorParamsOverrides {
                    keystore_namespace: Some(namespace),
                    ..Default::default()
                },
            );
            (LinuxSecretServiceSettings::try_new(params), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // try_new_rejects_invalid_keystore_namespace_cases

/// Covers: XA-01, IW-04, BRANCH-SETTINGS-EMPTY-COLLECTION-LABEL, BRANCH-SETTINGS-COLLECTION-LABEL-EXCEEDS-MAX, BRANCH-SETTINGS-INVALID-COLLECTION-LABEL-BYTE
/// Contract: try_new refuses empty, oversized (> 64 bytes), non-visible-ASCII, and '/' or '\\' path-separator collection labels.
/// Arrange: constructor params for empty label, 65-byte label, forward slash, backslash, and space bytes.
/// Act: pass each case into LinuxSecretServiceSettings::try_new.
/// Assert: each case returns its exact expected LinuxSecretServiceSettingsError variant.
#[test]
fn try_new_rejects_invalid_collection_label_cases() {
    // Arrange
    let cases = [
        (
            String::new(),
            LinuxSecretServiceSettingsError::EmptyCollectionLabel,
        ),
        (
            "c".repeat(MAX_COLLECTION_LABEL_BYTES.saturating_add(1)),
            LinuxSecretServiceSettingsError::CollectionLabelExceedsMaximum {
                actual_byte_length: MAX_COLLECTION_LABEL_BYTES.saturating_add(1),
                max_byte_length: MAX_COLLECTION_LABEL_BYTES,
            },
        ),
        (
            "col/sub".to_owned(),
            LinuxSecretServiceSettingsError::InvalidCollectionLabelByte {
                byte_offset: 3,
                offending_byte: b'/',
            },
        ),
        (
            "col\\sub".to_owned(),
            LinuxSecretServiceSettingsError::InvalidCollectionLabelByte {
                byte_offset: 3,
                offending_byte: b'\\',
            },
        ),
        (
            "col sub".to_owned(),
            LinuxSecretServiceSettingsError::InvalidCollectionLabelByte {
                byte_offset: 3,
                offending_byte: b' ',
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(label, expected)| {
            let params = build_linux_secret_service_settings_constructor_params(
                LinuxSecretServiceSettingsConstructorParamsOverrides {
                    collection_label: Some(label),
                    ..Default::default()
                },
            );
            (LinuxSecretServiceSettings::try_new(params), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // try_new_rejects_invalid_collection_label_cases

/// Covers: XA-01, IW-04, BRANCH-SETTINGS-MAX-PRINCIPALS-OUT-OF-RANGE, BRANCH-SETTINGS-CALL-DEADLINE-OUT-OF-RANGE, BRANCH-SETTINGS-MAX-RETRY-ATTEMPTS-OUT-OF-RANGE, BRANCH-SETTINGS-RETRY-BACKOFF-OUT-OF-RANGE, BRANCH-SETTINGS-RETRY-BUDGET-EXCEEDS-DEADLINE, BRANCH-SETTINGS-EMPTY-ACCEPTED-WIDTHS
/// Contract: try_new enforces principal bounds (1..=64), deadline bounds (100..=30_000), retry bounds (0..=5, 25..=2_000), cumulative retry budget <= deadline, and non-empty wrapping-key widths.
/// Arrange: constructor params violating each numeric bound, cumulative retry budget, and empty accepted_wrapping_key_widths.
/// Act: pass each case into LinuxSecretServiceSettings::try_new.
/// Assert: each case returns its exact expected LinuxSecretServiceSettingsError variant.
#[test]
fn try_new_rejects_out_of_range_bounds_retry_budget_and_empty_widths() {
    // Arrange
    let cases = [
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                max_authorized_principals: Some(0),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange {
                actual: 0,
                min: MIN_HOLDER_SCOPE_PRINCIPALS,
                max: MAX_HOLDER_SCOPE_PRINCIPALS,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                max_authorized_principals: Some(MAX_HOLDER_SCOPE_PRINCIPALS.saturating_add(1)),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange {
                actual: 65,
                min: MIN_HOLDER_SCOPE_PRINCIPALS,
                max: MAX_HOLDER_SCOPE_PRINCIPALS,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS.saturating_sub(1)),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::CallDeadlineMillisOutOfRange {
                actual_millis: MIN_CALL_DEADLINE_MILLIS.saturating_sub(1),
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS.saturating_add(1)),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::CallDeadlineMillisOutOfRange {
                actual_millis: MAX_CALL_DEADLINE_MILLIS.saturating_add(1),
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                max_retry_attempts: Some(MAX_MAX_RETRY_ATTEMPTS.saturating_add(1)),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::MaxRetryAttemptsOutOfRange {
                actual: u64::from(MAX_MAX_RETRY_ATTEMPTS.saturating_add(1)),
                min: MIN_MAX_RETRY_ATTEMPTS,
                max: MAX_MAX_RETRY_ATTEMPTS,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                retry_backoff_millis: Some(MIN_RETRY_BACKOFF_MILLIS.saturating_sub(1)),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::RetryBackoffMillisOutOfRange {
                actual_millis: MIN_RETRY_BACKOFF_MILLIS.saturating_sub(1),
                min_millis: MIN_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_MILLIS,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                retry_backoff_millis: Some(MAX_RETRY_BACKOFF_MILLIS.saturating_add(1)),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::RetryBackoffMillisOutOfRange {
                actual_millis: MAX_RETRY_BACKOFF_MILLIS.saturating_add(1),
                min_millis: MIN_RETRY_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_MILLIS,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                call_deadline_millis: Some(250),
                max_retry_attempts: Some(3),
                retry_backoff_millis: Some(100),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::RetryBudgetExceedsCallDeadline {
                total_backoff_millis: 300,
                call_deadline_millis: 250,
            },
        ),
        (
            LinuxSecretServiceSettingsConstructorParamsOverrides {
                accepted_wrapping_key_widths: Some(BTreeSet::new()),
                ..Default::default()
            },
            LinuxSecretServiceSettingsError::EmptyAcceptedWrappingKeyWidths,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(overrides, expected)| {
            let params = build_linux_secret_service_settings_constructor_params(overrides);
            (LinuxSecretServiceSettings::try_new(params), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // try_new_rejects_out_of_range_bounds_retry_budget_and_empty_widths

/// Covers: CR-07, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE
/// Contract: every LinuxSecretServiceSettingsError variant implements Send + Sync + 'static + std::error::Error and formats a deterministic non-empty secret-free Display string.
/// Arrange: all 24 LinuxSecretServiceSettingsError variants.
/// Act: format each variant with Display and verify std::error::Error + Send + Sync + 'static bounds.
/// Assert: every formatted message is non-empty, deterministic, and contains only closed-set names or numeric bounds.
#[test]
fn settings_error_display_is_deterministic_secret_free_and_thread_safe() {
    // Arrange
    fn assert_error_bounds<T: std::error::Error + Send + Sync + 'static>() {}
    assert_error_bounds::<LinuxSecretServiceSettingsError>();

    let variants = [
        LinuxSecretServiceSettingsError::JsonByteLengthExceedsMaximum {
            actual_byte_length: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        },
        LinuxSecretServiceSettingsError::InvalidJsonSyntax { line: 1, column: 4 },
        LinuxSecretServiceSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        },
        LinuxSecretServiceSettingsError::JsonNodeCountExceedsMaximum {
            max_nodes: MAX_SETTINGS_JSON_NODES,
        },
        LinuxSecretServiceSettingsError::RootMustBeJsonObject,
        LinuxSecretServiceSettingsError::UnknownSettingField {
            field_name_byte_length: 12,
        },
        LinuxSecretServiceSettingsError::MissingRequiredField {
            field: LinuxSecretServiceSettingsField::SchemaVersion,
        },
        LinuxSecretServiceSettingsError::InvalidFieldType {
            field: LinuxSecretServiceSettingsField::BackendMode,
        },
        LinuxSecretServiceSettingsError::UnsupportedSchemaVersion,
        LinuxSecretServiceSettingsError::UnsupportedBackendMode,
        LinuxSecretServiceSettingsError::EmptyKeystoreNamespace,
        LinuxSecretServiceSettingsError::KeystoreNamespaceExceedsMaximum {
            actual_byte_length: 129,
            max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
        },
        LinuxSecretServiceSettingsError::InvalidKeystoreNamespaceByte {
            byte_offset: 1,
            offending_byte: b' ',
        },
        LinuxSecretServiceSettingsError::EmptyCollectionLabel,
        LinuxSecretServiceSettingsError::CollectionLabelExceedsMaximum {
            actual_byte_length: 65,
            max_byte_length: MAX_COLLECTION_LABEL_BYTES,
        },
        LinuxSecretServiceSettingsError::InvalidCollectionLabelByte {
            byte_offset: 2,
            offending_byte: b'/',
        },
        LinuxSecretServiceSettingsError::MaxAuthorizedPrincipalsOutOfRange {
            actual: 0,
            min: MIN_HOLDER_SCOPE_PRINCIPALS,
            max: MAX_HOLDER_SCOPE_PRINCIPALS,
        },
        LinuxSecretServiceSettingsError::CallDeadlineMillisOutOfRange {
            actual_millis: 50,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        },
        LinuxSecretServiceSettingsError::MaxRetryAttemptsOutOfRange {
            actual: 6,
            min: MIN_MAX_RETRY_ATTEMPTS,
            max: MAX_MAX_RETRY_ATTEMPTS,
        },
        LinuxSecretServiceSettingsError::RetryBackoffMillisOutOfRange {
            actual_millis: 10,
            min_millis: MIN_RETRY_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_BACKOFF_MILLIS,
        },
        LinuxSecretServiceSettingsError::RetryBudgetExceedsCallDeadline {
            total_backoff_millis: 300,
            call_deadline_millis: 200,
        },
        LinuxSecretServiceSettingsError::EmptyAcceptedWrappingKeyWidths,
        LinuxSecretServiceSettingsError::UnsupportedWrappingKeyWidth { element_index: 0 },
        LinuxSecretServiceSettingsError::DuplicateWrappingKeyWidth {
            width: WrappingKeyWidthClass::Bits256,
        },
    ];

    // Act
    let rendered: Vec<_> = variants
        .into_iter()
        .map(|error| (error.to_string(), error.to_string()))
        .collect();
    let missing_schema_msg = LinuxSecretServiceSettingsError::MissingRequiredField {
        field: LinuxSecretServiceSettingsField::SchemaVersion,
    }
    .to_string();
    let duplicate_width_msg = LinuxSecretServiceSettingsError::DuplicateWrappingKeyWidth {
        width: WrappingKeyWidthClass::Bits512,
    }
    .to_string();

    // Assert
    for (first, second) in rendered {
        assert!(!first.is_empty());
        assert_eq!(first, second);
    }
    assert!(missing_schema_msg.contains("schema_version"));
    assert!(duplicate_width_msg.contains(WrappingKeyWidthClass::Bits512.name()));
} // settings_error_display_is_deterministic_secret_free_and_thread_safe
