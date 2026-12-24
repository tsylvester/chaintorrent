//! Unit tests for `import_settings_document` pre-parse byte ceilings, JSON syntax/root checks, unexpected root keys, schema version admission, and metadata validation in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use serde_json::{Value, json};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    ForbiddenSettingKind, ProtocolFixedFieldKind, SettingsDocumentVersion,
    SettingsSurfaceIdentifier,
};
use crate::error::{SettingsDocumentParseFailureKind, SettingsLocalRefusalCause};

use super::test::{
    assert_default_nonce_recovered_intact, expected_codec_local_error, params_with_correlation,
};
use super::{
    DocumentCeilingPresetParams, ImportSettingsDocumentDepsOverrides,
    ImportSettingsDocumentParamsOverrides, ImportSettingsDocumentPayload,
    ImportSettingsDocumentPayloadCorruptions, SettingsDocumentByteCeiling,
    SettingsDocumentCeilingPreset, SettingsDocumentKind, build_import_settings_document_deps,
    build_import_settings_document_params, import_settings_document,
    invalidate_import_settings_document_payload,
};

/// Covers: ST-03, XA-01, BRANCH-IMPORT-EMPTY-OR-CEILING-EXCEEDED
/// Contract: import_settings_document refuses 0-byte payloads with EmptyDocument and over-ceiling bytes with DocumentCeilingExceeded strictly before JSON parsing, preserving caller surface, correlation fields, and unconsumed SingleUseWrapper nonce, while emitting secret-free telemetry.
/// Arrange: empty byte vector and 257-byte payload against Minimum256B ceiling with correlation tokens and armed telemetry capture.
/// Act: call import_settings_document on both payloads.
/// Assert: exact whole EmptyDocument and DocumentCeilingExceeded errors, intact presence nonce recovery, and captured warn events.
#[test]
fn import_refuses_empty_and_over_ceiling_bytes_before_parsing() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fencing = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let ceiling = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
        preset: SettingsDocumentCeilingPreset::Minimum256B,
    });
    let oversized = vec![b'{'; 257];

    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 16,
    });

    // Act
    let mut empty_params =
        params_with_correlation(SettingsSurfaceIdentifier::Desktop, stage_key, fencing);
    empty_params.max_document_bytes = ceiling;
    let empty_err = import_settings_document(
        &deps,
        empty_params,
        ImportSettingsDocumentPayload::UntrustedBytes(Vec::new()),
    )
    .expect_err("empty bytes must be refused");

    let mut over_params =
        params_with_correlation(SettingsSurfaceIdentifier::Desktop, stage_key, fencing);
    over_params.max_document_bytes = ceiling;
    let over_err = import_settings_document(
        &deps,
        over_params,
        ImportSettingsDocumentPayload::UntrustedBytes(oversized),
    )
    .expect_err("over-ceiling bytes must be refused before serde_json");

    let captured = guard.finish();

    // Assert
    assert_eq!(
        empty_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Desktop,
            None,
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(empty_err);

    assert_eq!(
        over_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Desktop,
            None,
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes: 257,
                max_bytes: ceiling.max_bytes(),
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(over_err);

    assert_eq!(captured.events.len(), 2);
    assert_eq!(captured.events[0].level, tracing::Level::WARN);
    assert_eq!(
        captured.events[0].field("refusal_kind"),
        Some("document_parse_failure")
    );
    assert_eq!(captured.events[1].level, tracing::Level::WARN);
    assert_eq!(
        captured.events[1].field("refusal_kind"),
        Some("document_ceiling_exceeded")
    );
} // import_refuses_empty_and_over_ceiling_bytes_before_parsing

/// Covers: ST-03, XA-01, BRANCH-IMPORT-MALFORMED-JSON-OR-NON-OBJECT-ROOT
/// Contract: import_settings_document refuses malformed JSON syntax and non-object roots without echoing raw untrusted JSON text, preserving unconsumed SingleUseWrapper nonce intact.
/// Arrange: broken JSON carrying a secret marker string, JSON array bytes, and JSON scalar UntrustedJson under armed telemetry capture.
/// Act: invoke import_settings_document on all three inputs.
/// Assert: exact MalformedJsonSyntax and NonObjectRoot errors, intact nonce recovery, and zero secret marker in error text or telemetry.
#[test]
fn import_refuses_malformed_json_and_non_object_roots_without_echoing_payload() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 16,
    });

    // Act
    let syntax_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedBytes(b"{RAW_SECRET_PAYLOAD_999".to_vec()),
    )
    .expect_err("malformed syntax must fail");
    let array_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedBytes(b"[1, 2, 3]".to_vec()),
    )
    .expect_err("array root must fail");
    let scalar_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedJson(Value::Bool(true)),
    )
    .expect_err("scalar root must fail");
    let captured = guard.finish();

    // Assert
    let syntax_display = syntax_err.to_string();
    assert!(!syntax_display.contains("RAW_SECRET_PAYLOAD_999"));
    assert_eq!(
        syntax_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::MalformedJsonSyntax,
                setting: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(syntax_err);

    for err in [array_err, scalar_err] {
        assert_eq!(
            err,
            expected_codec_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: SettingsDocumentParseFailureKind::NonObjectRoot,
                    setting: None,
                },
                true,
            )
        );
        assert_default_nonce_recovered_intact(err);
    }

    assert_eq!(captured.events.len(), 3);
    for event in &captured.events {
        assert!(!format!("{event:?}").contains("RAW_SECRET_PAYLOAD_999"));
    }
} // import_refuses_malformed_json_and_non_object_roots_without_echoing_payload

/// Covers: ST-03, ST-04, ST-08, XA-01, BRANCH-IMPORT-ENVELOPE-UNEXPECTED-KEY-REFUSED
/// Contract: unexpected root envelope keys classify via SettingsAdmissionKeyClassification::classify into SecretMaterialRefused, ForbiddenSetting, ProtocolFixedOverride, or UnexpectedFieldType while preserving the presence nonce.
/// Arrange: four corrupted V1 envelopes adding one secret key, one forbidden setting, one protocol-fixed field, and one unknown root field.
/// Act: call import_settings_document on each envelope.
/// Assert: exact expected refusal cause for each key class and intact presence nonce recovery.
#[test]
fn import_classifies_unexpected_root_envelope_keys_by_security_cause() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let cases = [
        (
            "piece_group_key",
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::PieceGroupKey),
                custody_class: Some(SecretCustodyClass::MemoryOnly),
            },
        ),
        (
            "disable_hard_zeroization",
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::DisableHardZeroization,
            },
        ),
        (
            "piece_group_size",
            SettingsLocalRefusalCause::ProtocolFixedOverride {
                field: ProtocolFixedFieldKind::PieceGroupSize,
            },
        ),
        (
            "unexpected_top_level_field",
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        ),
    ];

    // Act & Assert
    for (extra_key, expected_cause) in cases {
        let mut extra_fields = BTreeMap::new();
        extra_fields.insert(extra_key.to_owned(), Value::Bool(true));
        let payload_json =
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                extra_fields,
                ..Default::default()
            });
        let err = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
            ImportSettingsDocumentPayload::UntrustedJson(payload_json),
        )
        .expect_err("unexpected root key must be refused");
        assert_eq!(
            err,
            expected_codec_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                None,
                expected_cause,
                true,
            )
        );
        assert_default_nonce_recovered_intact(err);
    }
} // import_classifies_unexpected_root_envelope_keys_by_security_cause

/// Covers: IC-04, ST-04, XA-01, BRANCH-IMPORT-SCHEMA-VERSION-INVALID-OR-UNSUPPORTED
/// Contract: missing or non-string schema_version refuses as MissingRequiredField/UnexpectedFieldType and unrecognized version strings refuse as UnsupportedDocumentVersion { highest_supported: V1 } without echoing version text, preserving presence nonce.
/// Arrange: V1 envelope with missing schema_version, numeric schema_version, and unsupported "v99_SECRET_VER" string.
/// Act: call import_settings_document on each payload.
/// Assert: exact MissingRequiredField, UnexpectedFieldType, and UnsupportedDocumentVersion errors with intact nonce recovery and zero raw version echo.
#[test]
fn import_refuses_missing_non_string_and_unsupported_schema_versions() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let mut missing = invalidate_import_settings_document_payload(Default::default());
    missing
        .as_object_mut()
        .expect("object")
        .remove("schema_version");
    let non_string =
        invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
            schema_version: Some(json!(1)),
            ..Default::default()
        });
    let unsupported =
        invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
            schema_version: Some(json!("v99_SECRET_VER")),
            ..Default::default()
        });

    // Act
    let missing_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedJson(missing),
    )
    .expect_err("missing schema_version must fail");
    let type_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedJson(non_string),
    )
    .expect_err("non-string schema_version must fail");
    let unsupported_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedJson(unsupported),
    )
    .expect_err("unsupported schema_version must fail");

    // Assert
    assert!(!unsupported_err.to_string().contains("v99_SECRET_VER"));
    assert_eq!(
        missing_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                setting: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(missing_err);

    assert_eq!(
        type_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(type_err);

    assert_eq!(
        unsupported_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::UnsupportedDocumentVersion {
                highest_supported: SettingsDocumentVersion::V1,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(unsupported_err);
} // import_refuses_missing_non_string_and_unsupported_schema_versions

/// Covers: IC-04, ST-04, XA-01, BRANCH-IMPORT-METADATA-KIND-OR-TIMESTAMP-REFUSED
/// Contract: missing/non-string/unknown/mismatched document_kind and missing/non-u64/zero exported_at_unix_millis refuse fail-closed while preserving presence nonce.
/// Arrange: payloads violating each document_kind and exported_at_unix_millis rule plus expected_kind mismatch.
/// Act: invoke import_settings_document on every metadata failure case.
/// Assert: exact MissingRequiredField, UnexpectedFieldType, or InvalidIdentifierSpelling errors and intact nonce recovery.
#[test]
fn import_refuses_invalid_or_mismatched_kind_and_timestamp_metadata() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());

    let mut missing_kind = invalidate_import_settings_document_payload(Default::default());
    missing_kind
        .as_object_mut()
        .expect("object")
        .remove("document_kind");

    let mut missing_ts = invalidate_import_settings_document_payload(Default::default());
    missing_ts
        .as_object_mut()
        .expect("object")
        .remove("exported_at_unix_millis");

    let cases: Vec<(
        Option<SettingsDocumentKind>,
        Value,
        SettingsDocumentParseFailureKind,
    )> = vec![
        (
            None,
            missing_kind,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        ),
        (
            None,
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                document_kind: Some(json!(42)),
                ..Default::default()
            }),
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ),
        (
            None,
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                document_kind: Some(json!("snapshot")),
                ..Default::default()
            }),
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        ),
        (
            Some(SettingsDocumentKind::Backup),
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                document_kind: Some(json!("export")),
                ..Default::default()
            }),
            SettingsDocumentParseFailureKind::InvalidIdentifierSpelling,
        ),
        (
            None,
            missing_ts,
            SettingsDocumentParseFailureKind::MissingRequiredField,
        ),
        (
            None,
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                exported_at_unix_millis: Some(json!("1700000000000")),
                ..Default::default()
            }),
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ),
        (
            None,
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                exported_at_unix_millis: Some(json!(-5)),
                ..Default::default()
            }),
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ),
        (
            None,
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                exported_at_unix_millis: Some(json!(0)),
                ..Default::default()
            }),
            SettingsDocumentParseFailureKind::UnexpectedFieldType,
        ),
    ];

    // Act & Assert
    for (expected_kind, payload, expected_parse_kind) in cases {
        let err = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides {
                expected_kind: Some(expected_kind),
                ..Default::default()
            }),
            ImportSettingsDocumentPayload::UntrustedJson(payload),
        )
        .expect_err("invalid metadata must be refused");
        assert_eq!(
            err,
            expected_codec_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                None,
                SettingsLocalRefusalCause::DocumentParseFailure {
                    kind: expected_parse_kind,
                    setting: None,
                },
                true,
            )
        );
        assert_default_nonce_recovered_intact(err);
    }
} // import_refuses_invalid_or_mismatched_kind_and_timestamp_metadata
