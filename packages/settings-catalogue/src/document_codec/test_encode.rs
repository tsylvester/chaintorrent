//! Unit tests for `EncodedSettingsDocument::try_new`, secret-free scanning during encode, byte-ceiling enforcement, and telemetry capture in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
use serde_json::{Value, json};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::admission::{
    AdmittedSettingsSnapshotOverrides, SettingValue, ValidatedStoreRootPath,
    ValidatedStoreRootPathConstructorParams, build_admitted_settings_snapshot,
};
use crate::declaration::{SettingIdentifier, SettingsDocumentVersion, SettingsSurfaceIdentifier};
use crate::error::{SettingsDocumentParseFailureKind, SettingsLocalRefusalCause};

use super::encode::encode_entries_json;
use super::test::expected_codec_local_error;
use super::{
    DocumentCeilingPresetParams, EncodedSettingsDocument,
    EncodedSettingsDocumentConstructorParamsOverrides, MAX_SETTINGS_DOCUMENT_JSON_DEPTH,
    MAX_SETTINGS_DOCUMENT_SCAN_NODES, SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS,
    SettingsDocumentByteCeiling, SettingsDocumentCeilingPreset, SettingsDocumentKind,
    SettingsDocumentMetadata, build_encoded_settings_document_constructor_params,
    build_settings_document_byte_ceiling, build_settings_document_timestamp,
};

/// Covers: ST-03, ST-04, BRANCH-ENCODE-EMPTY-SNAPSHOT-REFUSED
/// Contract: encoding an empty snapshot entries vector refuses fail-closed with EmptyDocument attributed to params.surface and emits a secret-free tracing refusal event.
/// Arrange: valid metadata, ceiling, SettingsSurfaceIdentifier::Desktop, empty entries vector, and armed telemetry capture.
/// Act: invoke encode_entries_json with empty entries.
/// Assert: returns exact whole EmptyDocument SettingsCatalogueError attributed to Desktop and captures the warning refusal event inside the encode span.
#[test]
fn encode_refuses_empty_snapshot_with_surface_attribution_and_telemetry() {
    // Arrange
    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 16,
    });
    let timestamp = build_settings_document_timestamp(Default::default());
    let ceiling = build_settings_document_byte_ceiling(Default::default());

    // Act
    let err = encode_entries_json(
        SettingsDocumentVersion::V1,
        SettingsDocumentKind::Backup,
        timestamp,
        ceiling,
        SettingsSurfaceIdentifier::Desktop,
        Vec::new(),
    )
    .expect_err("empty entries must be refused");
    let captured = guard.finish();

    // Assert
    assert_eq!(
        err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Desktop,
            None,
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
            false,
        )
    );
    assert_eq!(captured.spans.len(), 1);
    assert_eq!(captured.spans[0].name, "encode_settings_document");
    assert_eq!(captured.events.len(), 1);
    assert_eq!(captured.events[0].level, tracing::Level::WARN);
    assert_eq!(
        captured.events[0].parent_span_id,
        Some(captured.spans[0].id)
    );
    assert_eq!(
        captured.events[0].field("refusal_kind"),
        Some("document_parse_failure")
    );
    assert_eq!(captured.events[0].field("surface"), Some("desktop"));
} // encode_refuses_empty_snapshot_with_surface_attribution_and_telemetry

/// Covers: ST-04, ST-08, BRANCH-ENCODE-SECRET-SCAN-OR-SERIALIZE-REFUSED
/// Contract: EncodedSettingsDocument::try_new and the bounded iterative scanner refuse PEM private-key markers, HTTP(S) authority '@' credentials, and secret object keys with SecretMaterialRefused, and refuse JSON depth > 16 or node count > 16_384 with SerializationFailed, emitting secret-free tracing refusal events.
/// Arrange: admitted snapshots carrying PEM marker and HTTP(S) '@' credential in store-root paths, plus internal entry payloads carrying secret object keys, depth 18 nesting, and > 16_384 nodes.
/// Act: invoke EncodedSettingsDocument::try_new and encode_entries_json under telemetry capture.
/// Assert: exact whole SecretMaterialRefused and SerializationFailed errors attributed to params.surface with zero raw secret strings in captured telemetry.
#[test]
fn encode_refuses_embedded_secrets_and_depth_or_node_budget_overflow() {
    // Arrange: PEM private-key marker inside an admitted store-root path
    let pem_marker = SETTINGS_DOCUMENT_PEM_PRIVATE_KEY_MARKERS[0];
    let pem_path = ValidatedStoreRootPath::try_new(ValidatedStoreRootPathConstructorParams {
        store_root: StoreRootKind::Temporary,
        path_syntax: PathSyntaxKind::PosixAbsolute,
        raw_path: format!("/var/ct/{pem_marker}"),
    })
    .expect("POSIX path containing PEM marker is structurally valid as a path");
    let mut pem_entries = BTreeMap::new();
    pem_entries.insert(
        SettingIdentifier::TemporaryRoot,
        SettingValue::StoreRootPath(pem_path),
    );
    let pem_snapshot = build_admitted_settings_snapshot(AdmittedSettingsSnapshotOverrides {
        entries: Some(pem_entries),
    });

    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 32,
    });

    // Act: PEM marker via public EncodedSettingsDocument::try_new
    let pem_err =
        EncodedSettingsDocument::try_new(build_encoded_settings_document_constructor_params(
            EncodedSettingsDocumentConstructorParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::VscodeExtension),
                snapshot: Some(pem_snapshot),
                ..Default::default()
            },
        ))
        .expect_err("PEM marker must be refused on encode");

    // Arrange & Act: HTTP(S) authority '@' credential inside a store-root path via public try_new
    let url_path = ValidatedStoreRootPath::try_new(ValidatedStoreRootPathConstructorParams {
        store_root: StoreRootKind::Temporary,
        path_syntax: PathSyntaxKind::PosixAbsolute,
        raw_path: "/var/ct/https://alice:topsecret@rpc.example.com/v1".to_owned(),
    })
    .expect("POSIX path carrying credential URL is syntactically valid path");
    let mut url_entries = BTreeMap::new();
    url_entries.insert(
        SettingIdentifier::TemporaryRoot,
        SettingValue::StoreRootPath(url_path),
    );
    let url_snapshot = build_admitted_settings_snapshot(AdmittedSettingsSnapshotOverrides {
        entries: Some(url_entries),
    });
    let url_err =
        EncodedSettingsDocument::try_new(build_encoded_settings_document_constructor_params(
            EncodedSettingsDocumentConstructorParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::Cli),
                snapshot: Some(url_snapshot),
                ..Default::default()
            },
        ))
        .expect_err("credential URL must be refused on encode");

    // Arrange & Act: secret object key, excessive nesting depth, and excessive node count
    let ts = build_settings_document_timestamp(Default::default());
    let ceiling = build_settings_document_byte_ceiling(Default::default());
    let secret_key_err = encode_entries_json(
        SettingsDocumentVersion::V1,
        SettingsDocumentKind::Export,
        ts,
        ceiling,
        SettingsSurfaceIdentifier::Ipc,
        vec![json!({ "key": "pin_live_project_artifacts", "value": { "piece_group_key": "deadbeef" } })],
    )
    .expect_err("secret object key must be refused");

    let mut deep = Value::Bool(true);
    for _ in 0..=MAX_SETTINGS_DOCUMENT_JSON_DEPTH {
        deep = Value::Array(vec![deep]);
    }
    let depth_err = encode_entries_json(
        SettingsDocumentVersion::V1,
        SettingsDocumentKind::Export,
        ts,
        ceiling,
        SettingsSurfaceIdentifier::Cli,
        vec![json!({ "key": "pin_live_project_artifacts", "value": deep })],
    )
    .expect_err("depth overflow must be refused");

    let wide = Value::Array(vec![
        Value::Bool(true);
        MAX_SETTINGS_DOCUMENT_SCAN_NODES.saturating_add(1)
    ]);
    let node_err = encode_entries_json(
        SettingsDocumentVersion::V1,
        SettingsDocumentKind::Export,
        ts,
        ceiling,
        SettingsSurfaceIdentifier::Cli,
        vec![json!({ "key": "pin_live_project_artifacts", "value": wide })],
    )
    .expect_err("node count overflow must be refused");

    let captured = guard.finish();

    // Assert
    assert_eq!(
        pem_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::VscodeExtension,
            None,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: None,
                custody_class: None,
            },
            false,
        )
    );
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
            false,
        )
    );
    assert_eq!(
        secret_key_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Ipc,
            None,
            None,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::PieceGroupKey),
                custody_class: Some(SecretCustodyClass::MemoryOnly),
            },
            false,
        )
    );
    assert_eq!(
        depth_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::SerializationFailed,
                setting: None,
            },
            false,
        )
    );
    assert_eq!(node_err, depth_err);

    assert_eq!(captured.events.len(), 5);
    for event in &captured.events {
        assert_eq!(event.level, tracing::Level::WARN);
        let debug_event = format!("{event:?}");
        assert!(!debug_event.contains("topsecret"));
        assert!(!debug_event.contains(pem_marker));
        assert!(!debug_event.contains("deadbeef"));
    }
} // encode_refuses_embedded_secrets_and_depth_or_node_budget_overflow

/// Covers: ST-03, ST-04, XA-01, BRANCH-ENCODE-CEILING-EXCEEDED
/// Contract: EncodedSettingsDocument::try_new refuses serialized JSON exceeding params.max_document_bytes with DocumentCeilingExceeded carrying exact actual_bytes and max_bytes and emits a secret-free tracing refusal event.
/// Arrange: full multi-category representative snapshot paired with Minimum256B ceiling and armed telemetry capture.
/// Act: invoke EncodedSettingsDocument::try_new.
/// Assert: returns DocumentCeilingExceeded with max_bytes == 256 and actual_bytes > 256 attributed to Desktop, and captures warning event carrying ceiling metadata.
#[test]
fn encode_refuses_document_exceeding_configured_ceiling() {
    // Arrange
    let ceiling = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
        preset: SettingsDocumentCeilingPreset::Minimum256B,
    });
    let full_encoded =
        EncodedSettingsDocument::try_new(build_encoded_settings_document_constructor_params(
            EncodedSettingsDocumentConstructorParamsOverrides::default(),
        ))
        .expect("representative snapshot fits in default ceiling");
    let expected_actual_bytes = full_encoded.as_bytes().len();
    assert!(expected_actual_bytes > usize::try_from(ceiling.max_bytes()).expect("fits"));

    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 16,
    });

    // Act
    let err = EncodedSettingsDocument::try_new(build_encoded_settings_document_constructor_params(
        EncodedSettingsDocumentConstructorParamsOverrides {
            max_document_bytes: Some(ceiling),
            surface: Some(SettingsSurfaceIdentifier::Desktop),
            ..Default::default()
        },
    ))
    .expect_err("snapshot exceeding 256 B ceiling must be refused");
    let captured = guard.finish();

    // Assert
    assert_eq!(
        err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Desktop,
            None,
            None,
            None,
            SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes: expected_actual_bytes,
                max_bytes: ceiling.max_bytes(),
            },
            false,
        )
    );
    assert_eq!(captured.events.len(), 1);
    assert_eq!(captured.events[0].level, tracing::Level::WARN);
    assert_eq!(
        captured.events[0].field("refusal_kind"),
        Some("document_ceiling_exceeded")
    );
    assert_eq!(
        captured.events[0].field("byte_length"),
        Some(expected_actual_bytes.to_string().as_str())
    );
    assert_eq!(captured.events[0].field("max_bytes"), Some("256"));
} // encode_refuses_document_exceeding_configured_ceiling

/// Covers: ST-04, IC-04, XA-01, BRANCH-ENCODE-SUCCESS
/// Contract: EncodedSettingsDocument::try_new produces deterministic canonical secret-free V1 JSON with ascending SettingIdentifier keys rendered via name(), exposes metadata/ceiling/count/str/bytes/consuming accessors, and emits a secret-free info tracing event.
/// Arrange: valid multi-category snapshot, Backup document kind, Standard64KiB ceiling, and armed telemetry capture.
/// Act: encode twice to verify determinism, parse output keys, call every accessor, and check captured telemetry.
/// Assert: both encodings match byte-for-byte, keys appear in strictly ascending SettingIdentifier order, accessors agree, and info event carries schema_version, document_kind, surface, entry_count, and byte_length.
#[test]
fn encode_succeeds_deterministically_with_ascending_keys_and_telemetry() {
    // Arrange
    let params = build_encoded_settings_document_constructor_params(
        EncodedSettingsDocumentConstructorParamsOverrides {
            document_kind: Some(SettingsDocumentKind::Backup),
            surface: Some(SettingsSurfaceIdentifier::Cli),
            ..Default::default()
        },
    );
    let expected_meta = SettingsDocumentMetadata {
        schema_version: params.schema_version,
        document_kind: params.document_kind,
        exported_at_unix_millis: params.exported_at_unix_millis,
    };
    let expected_keys: Vec<&str> = params
        .snapshot
        .entries()
        .keys()
        .map(|id| id.name())
        .collect();

    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 16,
    });

    // Act
    let first =
        EncodedSettingsDocument::try_new(params.clone()).expect("first encode must succeed");
    let second = EncodedSettingsDocument::try_new(params).expect("second encode must succeed");
    let captured = guard.finish();

    let parsed: Value =
        serde_json::from_str(first.as_str()).expect("encoded document must be valid JSON");
    let decoded_keys: Vec<&str> = parsed["entries"]
        .as_array()
        .expect("entries must be an array")
        .iter()
        .map(|entry| entry["key"].as_str().expect("entry key must be a string"))
        .collect();
    let cloned_str = first.as_str().to_owned();
    let cloned_bytes = first.as_bytes().to_vec();

    // Assert
    assert_eq!(first, second);
    assert_eq!(first.metadata(), expected_meta);
    assert_eq!(
        first.max_document_bytes(),
        build_settings_document_byte_ceiling(Default::default())
    );
    assert_eq!(first.entry_count(), expected_keys.len());
    assert_eq!(decoded_keys, expected_keys);
    assert_eq!(parsed["schema_version"].as_str(), Some("v1"));
    assert_eq!(parsed["document_kind"].as_str(), Some("backup"));
    assert_eq!(first.into_json_string(), cloned_str);
    assert_eq!(second.into_bytes(), cloned_bytes);

    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.events.len(), 2);
    assert_eq!(captured.events[0].level, tracing::Level::INFO);
    assert_eq!(
        captured.events[0].field("message"),
        Some("settings_document_encoded")
    );
    assert_eq!(captured.events[0].field("schema_version"), Some("v1"));
    assert_eq!(captured.events[0].field("document_kind"), Some("backup"));
    assert_eq!(captured.events[0].field("surface"), Some("cli"));
    assert_eq!(
        captured.events[0].field("entry_count"),
        Some(expected_keys.len().to_string().as_str())
    );
    assert_eq!(
        captured.events[0].field("byte_length"),
        Some(cloned_bytes.len().to_string().as_str())
    );
} // encode_succeeds_deterministically_with_ascending_keys_and_telemetry
