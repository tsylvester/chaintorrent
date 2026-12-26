//! Unit tests for `import_settings_document` secret scanning, depth/node budgets, entries array and entry-object shape validation, and entry-key classification in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use serde_json::{Value, json};

use crate::admission::{MAX_ADMISSION_SNAPSHOT_ENTRIES, MAX_SETTING_KEY_BYTES};
use crate::declaration::{
    ForbiddenSettingKind, ProtocolFixedFieldKind, SettingIdentifier, SettingsSurfaceIdentifier,
};
use crate::error::{SettingsDocumentParseFailureKind, SettingsLocalRefusalCause};

use super::test::{assert_default_nonce_recovered_intact, expected_codec_local_error};
use super::{
    ImportSettingsDocumentDepsOverrides, ImportSettingsDocumentParamsOverrides,
    ImportSettingsDocumentPayload, ImportSettingsDocumentPayloadCorruptions,
    MAX_SETTINGS_DOCUMENT_JSON_DEPTH, MAX_SETTINGS_DOCUMENT_SCAN_NODES,
    SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS, build_import_settings_document_deps,
    build_import_settings_document_params, import_settings_document,
    invalidate_import_settings_document_payload,
};

/// Covers: ST-04@v2, ST-08, XA-01, BRANCH-IMPORT-SECRET-SCAN-OR-DEPTH-REFUSED@v2
/// Contract: bounded iterative scan over entries refuses nested secret keys, HTTP(S) authority '@' credentials, and all six PEM private-key markers with SecretMaterialRefused, and refuses depth > 16 or node count > 16_384 with UnexpectedFieldType, preserving presence nonce.
/// Arrange: entries carrying nested SecretMaterialKind key, HTTP(S) '@' URL, each of the 6 PEM markers, depth-18 nested array, and > 16_384-node array.
/// Act: invoke import_settings_document on every payload.
/// Assert: exact SecretMaterialRefused or UnexpectedFieldType errors and intact presence nonce recovery.
#[test]
fn import_refuses_embedded_secrets_and_depth_or_node_overflow_in_entries() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());

    let nested_secret =
        invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
            entries: Some(
                json!([{ "key": "pin_live_project_artifacts", "value": { "holder_seed": "ab" } }]),
            ),
            ..Default::default()
        });
    let url_secret = invalidate_import_settings_document_payload(
        ImportSettingsDocumentPayloadCorruptions {
            entries: Some(
                json!([{ "key": "chain_archive_endpoint", "value": "https://bob:pw@example.org/rpc" }]),
            ),
            ..Default::default()
        },
    );

    // Act & Assert: nested secret key
    let nested_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedJson(nested_secret),
    )
    .expect_err("nested secret key must fail");
    assert_eq!(
        nested_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::HolderSeed),
                custody_class: Some(SecretCustodyClass::CustodyProtected),
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(nested_err);

    // Act & Assert: HTTP(S) credential URL
    let url_err = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
        ImportSettingsDocumentPayload::UntrustedJson(url_secret),
    )
    .expect_err("credential URL must fail");
    assert_eq!(
        url_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: None,
                custody_class: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(url_err);

    // Act & Assert: all 6 PEM markers
    for marker in SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS {
        let payload = invalidate_import_settings_document_payload(
            ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{
                    "key": "temporary_root",
                    "value": { "path_syntax": "posix_absolute", "path": format!("/var/ct/{marker}") }
                }])),
                ..Default::default()
            },
        );
        let err = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
            ImportSettingsDocumentPayload::UntrustedJson(payload),
        )
        .expect_err("PEM marker must fail");
        assert_eq!(
            err,
            expected_codec_local_error(
                SettingsSurfaceIdentifier::Cli,
                None,
                None,
                None,
                SettingsLocalRefusalCause::SecretMaterialRefused {
                    material_kind: None,
                    custody_class: None,
                },
                true,
            )
        );
        assert_default_nonce_recovered_intact(err);
    }

    // Act & Assert: depth overflow and node-count overflow
    let mut deep = Value::Bool(true);
    for _ in 0..=MAX_SETTINGS_DOCUMENT_JSON_DEPTH {
        deep = Value::Array(vec![deep]);
    }
    let deep_payload =
        invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
            entries: Some(json!([{ "key": "pin_live_project_artifacts", "value": deep }])),
            ..Default::default()
        });
    let wide_payload =
        invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
            entries: Some(Value::Array(vec![
                Value::Null;
                MAX_SETTINGS_DOCUMENT_SCAN_NODES
                    .saturating_add(1)
            ])),
            ..Default::default()
        });
    for payload in [deep_payload, wide_payload] {
        let err = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
            ImportSettingsDocumentPayload::UntrustedJson(payload),
        )
        .expect_err("budget overflow must fail");
        assert_eq!(
            err,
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
        assert_default_nonce_recovered_intact(err);
    }
} // import_refuses_embedded_secrets_and_depth_or_node_overflow_in_entries

/// Covers: ST-03@v2, ST-04@v2, ST-08, XA-01, BRANCH-IMPORT-ENTRIES-ARRAY-OR-ENTRY-SHAPE-REFUSED@v2
/// Contract: missing/non-array/empty/oversized entries and malformed entry objects or unexpected entry fields refuse fail-closed with exact security or structural causes while preserving presence nonce.
/// Arrange: payloads for every entries array and entry-object violation including unexpected forbidden, protocol-fixed, and unknown entry fields.
/// Act: invoke import_settings_document on every case.
/// Assert: exact whole SettingsCatalogueError and intact presence nonce recovery.
#[test]
fn import_refuses_invalid_entries_array_and_entry_object_shapes() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let mut missing_entries = invalidate_import_settings_document_payload(Default::default());
    missing_entries
        .as_object_mut()
        .expect("object")
        .remove("entries");

    let over_max_entries: Vec<Value> = (0..=MAX_ADMISSION_SNAPSHOT_ENTRIES)
        .map(|_| json!({ "key": "pin_live_project_artifacts", "value": true }))
        .collect();

    let cases: Vec<(Value, SettingsLocalRefusalCause)> = vec![
        (
            missing_entries,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!({ "not": "array" })),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([])),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(Value::Array(over_max_entries)),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([42])),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "value": true }])),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "key": "pin_live_project_artifacts" }])),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::MissingRequiredField,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "key": 123, "value": true }])),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(
                    json!([{ "key": "pin_live_project_artifacts", "value": true, "extra_field": 1 }]),
                ),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(
                    json!([{ "key": "pin_live_project_artifacts", "value": true, "disable_hard_zeroization": true }]),
                ),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::DisableHardZeroization,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(
                    json!([{ "key": "pin_live_project_artifacts", "value": true, "piece_group_size": 1 }]),
                ),
                ..Default::default()
            }),
            SettingsLocalRefusalCause::ProtocolFixedOverride {
                field: ProtocolFixedFieldKind::PieceGroupSize,
            },
        ),
    ];

    // Act & Assert
    for (payload, expected_cause) in cases {
        let err = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
            ImportSettingsDocumentPayload::UntrustedJson(payload),
        )
        .expect_err("invalid entries shape must fail");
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
} // import_refuses_invalid_entries_array_and_entry_object_shapes

/// Covers: ST-03@v2, ST-04@v2, ST-08, XA-01, BRANCH-IMPORT-ENTRY-KEY-REFUSED@v2
/// Contract: entry keys classifying as forbidden, protocol-fixed, secret pattern, oversized, unknown, or duplicate refuse fail-closed with exact causes and Setting(setting) scope on duplicate keys while preserving presence nonce.
/// Arrange: entries testing all six key-refusal classes.
/// Act: invoke import_settings_document on each case.
/// Assert: exact whole SettingsCatalogueError and intact presence nonce recovery.
#[test]
fn import_refuses_forbidden_protocol_fixed_secret_unknown_oversized_and_duplicate_entry_keys() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let oversized_key = "a".repeat(MAX_SETTING_KEY_BYTES.saturating_add(1));

    let cases: Vec<(Value, Option<SettingIdentifier>, SettingsLocalRefusalCause)> = vec![
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "key": "skip_per_attempt_quorum_view", "value": true }])),
                ..Default::default()
            }),
            None,
            SettingsLocalRefusalCause::ForbiddenSetting {
                kind: ForbiddenSettingKind::SkipPerAttemptQuorumView,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "key": "payload_cipher_iv", "value": "00" }])),
                ..Default::default()
            }),
            None,
            SettingsLocalRefusalCause::ProtocolFixedOverride {
                field: ProtocolFixedFieldKind::PayloadCipherIv,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "key": "wrapping_key", "value": "00" }])),
                ..Default::default()
            }),
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::WrappingKey),
                custody_class: Some(SecretCustodyClass::CustodyProtected),
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "key": oversized_key, "value": true }])),
                ..Default::default()
            }),
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnknownSettingKey,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([{ "key": "unknown_setting_xyz", "value": true }])),
                ..Default::default()
            }),
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnknownSettingKey,
                setting: None,
            },
        ),
        (
            invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
                entries: Some(json!([
                    { "key": "pin_live_project_artifacts", "value": true },
                    { "key": "pin_live_project_artifacts", "value": false }
                ])),
                ..Default::default()
            }),
            Some(SettingIdentifier::PinLiveProjectArtifacts),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::DuplicateSettingKey,
                setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
            },
        ),
    ];

    // Act & Assert
    for (payload, expected_setting, expected_cause) in cases {
        let err = import_settings_document(
            &deps,
            build_import_settings_document_params(ImportSettingsDocumentParamsOverrides::default()),
            ImportSettingsDocumentPayload::UntrustedJson(payload),
        )
        .expect_err("invalid entry key must fail");
        assert_eq!(
            err,
            expected_codec_local_error(
                SettingsSurfaceIdentifier::Cli,
                expected_setting,
                None,
                None,
                expected_cause,
                true,
            )
        );
        assert_default_nonce_recovered_intact(err);
    }
} // import_refuses_forbidden_protocol_fixed_secret_unknown_oversized_and_duplicate_entry_keys
