//! Unit tests proving document-shape, field-key, `schema_version`, `holder_scope`, `call_deadline_millis`, and `max_io_bytes` refusal branches of [`super::admit_os_filesystem_settings`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use filesystem_port::declaration::{
    FilesystemDeclarationDomain, FilesystemDeclarationError, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
};

use super::admit_os_filesystem_settings;
use super::interface::{
    MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH, MAX_SETTINGS_KEY_BYTE_LENGTH,
    OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION, OsFilesystemSettingsError, OsFilesystemSettingsField,
    SettingsJsonValueKind,
};
use super::mock::{
    AdmitOsFilesystemSettingsDepsOverrides, AdmitOsFilesystemSettingsParamsOverrides,
    OsFilesystemSettingsCorruptions, build_admit_os_filesystem_settings_deps,
    build_admit_os_filesystem_settings_params, invalidate_os_filesystem_settings,
};

/// Covers: SI-05, BRANCH-ADMIT-DOCUMENT-NOT-OBJECT
/// Contract: admit_os_filesystem_settings refuses every non-object JSON value (Null, Bool, Number, String, Array) with DocumentNotObject { actual_kind }.
/// Arrange: corrupted non-object JSON documents across Null, Bool, Number, String, and Array.
/// Act: invoke admit_os_filesystem_settings on each non-object document.
/// Assert: every case returns Err(OsFilesystemSettingsError::DocumentNotObject { actual_kind }).
#[test]
fn admit_refuses_non_object_json_documents() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let cases = [
        (serde_json::Value::Null, SettingsJsonValueKind::Null),
        (serde_json::Value::Bool(false), SettingsJsonValueKind::Bool),
        (
            serde_json::Value::Number(1_u64.into()),
            SettingsJsonValueKind::Number,
        ),
        (
            serde_json::Value::String(String::from("{}")),
            SettingsJsonValueKind::String,
        ),
        (
            serde_json::Value::Array(Vec::new()),
            SettingsJsonValueKind::Array,
        ),
    ];

    for (raw_doc, expected_kind) in cases {
        let corrupted = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            replacement_document: Some(raw_doc),
            ..Default::default()
        });

        // Act
        let outcome = admit_os_filesystem_settings(&deps, params, corrupted);

        // Assert
        assert_eq!(
            outcome,
            Err(OsFilesystemSettingsError::DocumentNotObject {
                actual_kind: expected_kind,
            }),
            "{}",
            expected_kind.name()
        );
    }
} // admit_refuses_non_object_json_documents

/// Covers: SI-05, BRANCH-ADMIT-UNKNOWN-OR-OVERSIZED-FIELD
/// Contract: admit_os_filesystem_settings rejects any unrecognized or oversized key fail-closed in deterministic map order before field-value inspection.
/// Arrange: objects carrying an oversized key (>64 bytes), a bounded unknown key, and multiple invalid keys ("aaa_first", "zzz_last") alongside an invalid schema_version.
/// Act: invoke admit_os_filesystem_settings on each corrupted object.
/// Assert: returns OversizedFieldName for >64 bytes and UnknownField for the earliest deterministic unknown key ("aaa_first").
#[test]
fn admit_refuses_unknown_and_oversized_keys_in_deterministic_order() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let oversized_key = "a".repeat(MAX_SETTINGS_KEY_BYTE_LENGTH.saturating_add(1));
    let oversized_doc = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
        schema_version: Some(serde_json::json!(999)),
        extra_fields: BTreeMap::from([(oversized_key, serde_json::Value::Null)]),
        ..Default::default()
    });
    let multi_unknown_doc = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
        schema_version: Some(serde_json::json!(999)),
        extra_fields: BTreeMap::from([
            (String::from("zzz_last"), serde_json::Value::Bool(true)),
            (String::from("aaa_first"), serde_json::Value::Bool(false)),
        ]),
        ..Default::default()
    });

    // Act
    let oversized_result = admit_os_filesystem_settings(&deps, params, oversized_doc);
    let multi_unknown_result = admit_os_filesystem_settings(&deps, params, multi_unknown_doc);

    // Assert
    assert_eq!(
        oversized_result,
        Err(OsFilesystemSettingsError::OversizedFieldName {
            actual_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH.saturating_add(1),
            max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH,
        })
    );
    assert_eq!(
        multi_unknown_result,
        Err(OsFilesystemSettingsError::UnknownField {
            field_name: String::from("aaa_first"),
        })
    );
} // admit_refuses_unknown_and_oversized_keys_in_deterministic_order

/// Covers: SI-05, BRANCH-ADMIT-SCHEMA-VERSION-INVALID
/// Contract: admit_os_filesystem_settings refuses missing, wrong-typed, non-u32 numeric, and unsupported schema_version values without defaulting.
/// Arrange: corrupted documents omitting schema_version, passing non-number kinds, passing negative/fractional/overflowing numbers, and passing version 0 or 2.
/// Act: invoke admit_os_filesystem_settings across each case.
/// Assert: each case returns the exact MissingRequiredField, UnexpectedValueKind, InvalidIntegerRepresentation, or UnsupportedSchemaVersion variant.
#[test]
fn admit_refuses_invalid_schema_version_cases() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let cases = [
        (
            "missing",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                omit_fields: BTreeSet::from([OsFilesystemSettingsField::SchemaVersion]),
                ..Default::default()
            }),
            OsFilesystemSettingsError::MissingRequiredField {
                field: OsFilesystemSettingsField::SchemaVersion,
            },
        ),
        (
            "null-kind",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                schema_version: Some(serde_json::Value::Null),
                ..Default::default()
            }),
            OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::SchemaVersion,
                expected_kind: SettingsJsonValueKind::Number,
                actual_kind: SettingsJsonValueKind::Null,
            },
        ),
        (
            "string-kind",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                schema_version: Some(serde_json::Value::String(String::from("1"))),
                ..Default::default()
            }),
            OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::SchemaVersion,
                expected_kind: SettingsJsonValueKind::Number,
                actual_kind: SettingsJsonValueKind::String,
            },
        ),
        (
            "negative",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                schema_version: Some(serde_json::json!(-1)),
                ..Default::default()
            }),
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::SchemaVersion,
            },
        ),
        (
            "fractional",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                schema_version: Some(serde_json::json!(1.0)),
                ..Default::default()
            }),
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::SchemaVersion,
            },
        ),
        (
            "u32-overflow",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                schema_version: Some(serde_json::json!(u64::from(u32::MAX).saturating_add(1))),
                ..Default::default()
            }),
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::SchemaVersion,
            },
        ),
        (
            "unsupported-zero",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                schema_version: Some(serde_json::json!(0)),
                ..Default::default()
            }),
            OsFilesystemSettingsError::UnsupportedSchemaVersion {
                actual_version: 0,
                supported_version: OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
            },
        ),
        (
            "unsupported-two",
            invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
                schema_version: Some(serde_json::json!(2)),
                ..Default::default()
            }),
            OsFilesystemSettingsError::UnsupportedSchemaVersion {
                actual_version: 2,
                supported_version: OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
            },
        ),
    ];

    for (label, doc, expected) in cases {
        // Act
        let outcome = admit_os_filesystem_settings(&deps, params, doc);

        // Assert
        assert_eq!(outcome, Err(expected), "{label}");
    }
} // admit_refuses_invalid_schema_version_cases

/// Covers: SI-05, BRANCH-ADMIT-HOLDER-SCOPE-INVALID
/// Contract: admit_os_filesystem_settings refuses missing, non-string, oversized (>64 bytes), and unrecognized holder_scope values while preserving FilesystemDeclarationError unchanged via Error::source.
/// Arrange: corrupted documents omitting holder_scope, passing an integer, passing a 65-byte string, and passing an unrecognized scope string "unknown_scope".
/// Act: invoke admit_os_filesystem_settings on each document and downcast Error::source on the declaration refusal.
/// Assert: exact refusal variants match and FilesystemDeclaration downcasts to FilesystemDeclarationError::UnknownIdentifierName { domain: HolderScope, unrecognized_name: "unknown_scope" }.
#[test]
fn admit_refuses_invalid_holder_scope_and_preserves_declaration_error() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let missing = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
        omit_fields: BTreeSet::from([OsFilesystemSettingsField::HolderScope]),
        ..Default::default()
    });
    let wrong_kind = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
        holder_scope: Some(serde_json::json!(3)),
        ..Default::default()
    });
    let oversized = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
        holder_scope: Some(serde_json::Value::String(
            "s".repeat(MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH.saturating_add(1)),
        )),
        ..Default::default()
    });
    let unrecognized = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
        holder_scope: Some(serde_json::Value::String(String::from("unknown_scope"))),
        ..Default::default()
    });
    let expected_inner = FilesystemDeclarationError::UnknownIdentifierName {
        domain: FilesystemDeclarationDomain::HolderScope,
        unrecognized_name: String::from("unknown_scope"),
    };

    // Act
    let missing_res = admit_os_filesystem_settings(&deps, params, missing);
    let wrong_kind_res = admit_os_filesystem_settings(&deps, params, wrong_kind);
    let oversized_res = admit_os_filesystem_settings(&deps, params, oversized);
    let unrecognized_res = admit_os_filesystem_settings(&deps, params, unrecognized);

    // Assert
    assert_eq!(
        missing_res,
        Err(OsFilesystemSettingsError::MissingRequiredField {
            field: OsFilesystemSettingsField::HolderScope,
        })
    );
    assert_eq!(
        wrong_kind_res,
        Err(OsFilesystemSettingsError::UnexpectedValueKind {
            field: OsFilesystemSettingsField::HolderScope,
            expected_kind: SettingsJsonValueKind::String,
            actual_kind: SettingsJsonValueKind::Number,
        })
    );
    assert_eq!(
        oversized_res,
        Err(OsFilesystemSettingsError::OversizedHolderScopeName {
            actual_bytes: MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH.saturating_add(1),
            max_bytes: MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH,
        })
    );
    assert_eq!(
        unrecognized_res,
        Err(OsFilesystemSettingsError::FilesystemDeclaration(
            expected_inner.clone()
        ))
    );
    if let Err(err) = unrecognized_res {
        let recovered = err
            .source()
            .and_then(|src| src.downcast_ref::<FilesystemDeclarationError>());
        assert_eq!(recovered, Some(&expected_inner));
    }
} // admit_refuses_invalid_holder_scope_and_preserves_declaration_error

/// Covers: SI-05, BRANCH-ADMIT-CALL-DEADLINE-INVALID
/// Contract: admit_os_filesystem_settings refuses present call_deadline_millis values that are non-number (including explicit null), non-u64, or outside 1..=300_000 without defaulting.
/// Arrange: corrupted documents supplying null, string, negative, fractional, 0, and 300_001 for call_deadline_millis.
/// Act: invoke admit_os_filesystem_settings on each document.
/// Assert: each case returns its exact UnexpectedValueKind, InvalidIntegerRepresentation, or CallDeadlineOutOfBounds error.
#[test]
fn admit_refuses_invalid_call_deadline_millis() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let cases = [
        (
            "explicit-null",
            serde_json::Value::Null,
            OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::CallDeadlineMillis,
                expected_kind: SettingsJsonValueKind::Number,
                actual_kind: SettingsJsonValueKind::Null,
            },
        ),
        (
            "string",
            serde_json::Value::String(String::from("30000")),
            OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::CallDeadlineMillis,
                expected_kind: SettingsJsonValueKind::Number,
                actual_kind: SettingsJsonValueKind::String,
            },
        ),
        (
            "negative",
            serde_json::json!(-1),
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::CallDeadlineMillis,
            },
        ),
        (
            "fractional",
            serde_json::json!(12.5),
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::CallDeadlineMillis,
            },
        ),
        (
            "zero-below-min",
            serde_json::json!(0),
            OsFilesystemSettingsError::CallDeadlineOutOfBounds {
                actual_millis: 0,
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            },
        ),
        (
            "above-max",
            serde_json::json!(MAX_FILESYSTEM_CALL_DEADLINE_MILLIS.saturating_add(1)),
            OsFilesystemSettingsError::CallDeadlineOutOfBounds {
                actual_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS.saturating_add(1),
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            },
        ),
    ];

    for (label, value, expected) in cases {
        let doc = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            call_deadline_millis: Some(value),
            ..Default::default()
        });

        // Act
        let outcome = admit_os_filesystem_settings(&deps, params, doc);

        // Assert
        assert_eq!(outcome, Err(expected), "{label}");
    }
} // admit_refuses_invalid_call_deadline_millis

/// Covers: SI-05, PR-04, BRANCH-ADMIT-MAX-IO-BYTES-INVALID
/// Contract: admit_os_filesystem_settings refuses present max_io_bytes values that are non-number (including explicit null), non-u64, or outside 1..=268_435_456 without defaulting.
/// Arrange: corrupted documents supplying null, bool, negative, fractional, 0, and 268_435_457 for max_io_bytes.
/// Act: invoke admit_os_filesystem_settings on each document.
/// Assert: each case returns its exact UnexpectedValueKind, InvalidIntegerRepresentation, or MaxIoBytesOutOfBounds error.
#[test]
fn admit_refuses_invalid_max_io_bytes() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let cases = [
        (
            "explicit-null",
            serde_json::Value::Null,
            OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::MaxIoBytes,
                expected_kind: SettingsJsonValueKind::Number,
                actual_kind: SettingsJsonValueKind::Null,
            },
        ),
        (
            "bool",
            serde_json::Value::Bool(true),
            OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::MaxIoBytes,
                expected_kind: SettingsJsonValueKind::Number,
                actual_kind: SettingsJsonValueKind::Bool,
            },
        ),
        (
            "negative",
            serde_json::json!(-10),
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::MaxIoBytes,
            },
        ),
        (
            "fractional",
            serde_json::json!(64.5),
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::MaxIoBytes,
            },
        ),
        (
            "zero-below-min",
            serde_json::json!(0),
            OsFilesystemSettingsError::MaxIoBytesOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
        (
            "above-max",
            serde_json::json!(MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1)),
            OsFilesystemSettingsError::MaxIoBytesOutOfBounds {
                actual_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES.saturating_add(1),
                min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
        ),
    ];

    for (label, value, expected) in cases {
        let doc = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            max_io_bytes: Some(value),
            ..Default::default()
        });

        // Act
        let outcome = admit_os_filesystem_settings(&deps, params, doc);

        // Assert
        assert_eq!(outcome, Err(expected), "{label}");
    }
} // admit_refuses_invalid_max_io_bytes
