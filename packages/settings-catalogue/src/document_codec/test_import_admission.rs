//! Unit tests for `import_settings_document` value narrowing, admission refusal propagation, unexpected outcome refusal, and lossless encode/import round-trips in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use serde_json::{Value, json};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::admission::{
    AdmittedSettingsSnapshotOverrides, RawSettingsAdmissionCallerParamsOverrides,
    SettingsAdmissionCaller, SettingsAdmissionParamsOverrides, build_admitted_settings_snapshot,
    build_raw_settings_admission_caller_params, build_settings_admission_params,
    mock_admit_settings_mutation,
};
use crate::declaration::{
    SettingIdentifier, SettingValueDomainKind, SettingsBoundFieldKind, SettingsSurfaceIdentifier,
};
use crate::error::{
    SettingsConstraintViolationKind, SettingsDocumentParseFailureKind, SettingsLocalRefusalCause,
};

use super::test::{
    assert_default_nonce_recovered_intact, expected_codec_local_error, params_with_correlation,
};
use super::{
    EncodedSettingsDocumentConstructorParamsOverrides, ImportSettingsDocumentDepsOverrides,
    ImportSettingsDocumentParamsOverrides, ImportSettingsDocumentPayload,
    ImportSettingsDocumentPayloadCorruptions, SettingsDocumentKind,
    build_encoded_settings_document, build_import_settings_document_deps,
    build_import_settings_document_params, import_settings_document,
    invalidate_import_settings_document_payload,
};

/// Covers: ST-03, ST-04, ST-08, XA-01, BRANCH-IMPORT-ENTRY-VALUE-NARROWING-REFUSED
/// Contract: when SettingValue::try_new refuses an entry value, import_settings_document preserves the exact inner local cause while attaching Setting(setting) scope, caller surface, policy correlation fields, and unconsumed SingleUseWrapper nonce.
/// Arrange: valid V1 envelope with a non-boolean JSON value for PinLiveProjectArtifacts and an out-of-bounds value for DiagnosticsMetricsRetention, carrying correlation tokens and Desktop surface.
/// Act: invoke import_settings_document on both payloads.
/// Assert: exact inner refusal cause with Setting(setting) scope, Desktop surface, correlation tokens, and intact presence nonce recovery.
#[test]
fn import_preserves_inner_value_narrowing_cause_with_setting_scope_and_nonce() {
    // Arrange
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fencing = build_fencing_token(FencingTokenConstructorParamsOverrides::default());

    let wrong_type =
        invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
            entries: Some(json!([{ "key": "pin_live_project_artifacts", "value": "not_a_bool" }])),
            ..Default::default()
        });
    let out_of_bounds =
        invalidate_import_settings_document_payload(ImportSettingsDocumentPayloadCorruptions {
            entries: Some(json!([{ "key": "diagnostics_metrics_retention", "value": 999_999 }])),
            ..Default::default()
        });

    // Act
    let type_err = import_settings_document(
        &deps,
        params_with_correlation(SettingsSurfaceIdentifier::Desktop, stage_key, fencing),
        ImportSettingsDocumentPayload::UntrustedJson(wrong_type),
    )
    .expect_err("wrong JSON value type must fail");
    let bounds_err = import_settings_document(
        &deps,
        params_with_correlation(SettingsSurfaceIdentifier::Desktop, stage_key, fencing),
        ImportSettingsDocumentPayload::UntrustedJson(out_of_bounds),
    )
    .expect_err("out-of-bounds metrics retention must fail");

    // Assert
    assert_eq!(
        type_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Desktop,
            Some(SettingIdentifier::PinLiveProjectArtifacts),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(SettingIdentifier::PinLiveProjectArtifacts),
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(type_err);

    assert_eq!(
        bounds_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Desktop,
            Some(SettingIdentifier::DiagnosticsMetricsRetention),
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::DiagnosticsMetricsRetention,
                violation: SettingsConstraintViolationKind::OutOfBounds,
                expected_domain: Some(SettingValueDomainKind::MetricsRetention),
                bound_field: Some(SettingsBoundFieldKind::MetricsRetentionHours),
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(bounds_err);
} // import_preserves_inner_value_narrowing_cause_with_setting_scope_and_nonce

/// Covers: ST-03, ST-04, ST-08, BRANCH-IMPORT-ADMISSION-REFUSED, BRANCH-IMPORT-ADMISSION-UNEXPECTED-OUTCOME-REFUSED
/// Contract: admission Err is propagated unchanged with a secret-free tracing refusal event; an unexpected SingleUpdate Ok outcome from admit_settings_mutation refuses fail-closed with UnexpectedFieldType while preserving caller surface, correlation tokens, and presence nonce intact.
/// Arrange: valid encoded document imported once with an AnyLocalCaller (causing admission refusal) and once with mock_admit_settings_mutation (returning SingleUpdate), both under telemetry capture.
/// Act: invoke import_settings_document for both cases.
/// Assert: admission refusal propagates ControlPrincipalRequired unchanged; unexpected SingleUpdate outcome yields UnexpectedFieldType with intact nonce recovery and warn telemetry.
#[test]
fn import_propagates_admission_refusal_and_refuses_unexpected_single_update_outcome() {
    // Arrange
    let encoded = build_encoded_settings_document(
        EncodedSettingsDocumentConstructorParamsOverrides::default(),
    );
    let real_deps =
        build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());
    let single_update_deps =
        build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides {
            admit_settings_mutation: Some(mock_admit_settings_mutation),
            ..Default::default()
        });

    let unpriv_caller = SettingsAdmissionCaller::from_raw(
        build_raw_settings_admission_caller_params(RawSettingsAdmissionCallerParamsOverrides {
            authority_tier: Some(ipc_port::declaration::IpcCallerAuthorityTier::AnyLocalCaller),
            principal: Some(None),
            confirmation_surface: Some(None),
            ..Default::default()
        }),
    );
    let unpriv_params =
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides {
            admission_params: Some(build_settings_admission_params(
                SettingsAdmissionParamsOverrides {
                    caller: Some(unpriv_caller),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fencing = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let mismatch_params =
        params_with_correlation(SettingsSurfaceIdentifier::Ipc, stage_key, fencing);

    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 16,
    });

    // Act
    let admission_err = import_settings_document(
        &real_deps,
        unpriv_params,
        ImportSettingsDocumentPayload::UntrustedBytes(encoded.as_bytes().to_vec()),
    )
    .expect_err("unprivileged caller must be refused by admission");
    let outcome_err = import_settings_document(
        &single_update_deps,
        mismatch_params,
        ImportSettingsDocumentPayload::UntrustedBytes(encoded.into_bytes()),
    )
    .expect_err("SingleUpdate outcome on FullSnapshot import must be refused");
    let captured = guard.finish();

    // Assert
    assert_eq!(
        admission_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            None,
            SettingsLocalRefusalCause::ControlPrincipalRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(admission_err);

    assert_eq!(
        outcome_err,
        expected_codec_local_error(
            SettingsSurfaceIdentifier::Ipc,
            None,
            Some(stage_key),
            Some(fencing),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: None,
            },
            true,
        )
    );
    assert_default_nonce_recovered_intact(outcome_err);

    assert_eq!(captured.events.len(), 2);
    assert_eq!(captured.events[0].level, tracing::Level::WARN);
    assert_eq!(
        captured.events[0].field("refusal_kind"),
        Some("control_principal_required")
    );
    assert_eq!(captured.events[1].level, tracing::Level::WARN);
    assert_eq!(
        captured.events[1].field("refusal_kind"),
        Some("document_parse_failure")
    );
} // import_propagates_admission_refusal_and_refuses_unexpected_single_update_outcome

/// Covers: ST-03, ST-04, IC-04, XA-01, BRANCH-IMPORT-SUCCESS
/// Contract: valid V1 backup and export documents encode and import losslessly through both UntrustedBytes and UntrustedJson payloads, preserving metadata, admitted snapshot entries, policy flags, and unconsumed presence nonce, and emitting secret-free info telemetry.
/// Arrange: full multi-category representative AdmittedSettingsSnapshot encoded as Backup and as Export, plus armed telemetry capture.
/// Act: import Backup via UntrustedBytes with expected_kind Some(Backup) and Export via UntrustedJson with expected_kind None.
/// Assert: both imports return Ok matching original metadata and entries exactly, preserve unconsumed presence nonce, and emit info events carrying schema_version, document_kind, surface, and entry_count.
#[test]
fn encode_and_import_round_trip_losslessly_with_telemetry() {
    // Arrange
    let snapshot = build_admitted_settings_snapshot(AdmittedSettingsSnapshotOverrides::default());
    let backup_encoded =
        build_encoded_settings_document(EncodedSettingsDocumentConstructorParamsOverrides {
            document_kind: Some(SettingsDocumentKind::Backup),
            snapshot: Some(snapshot.clone()),
            ..Default::default()
        });
    let export_encoded =
        build_encoded_settings_document(EncodedSettingsDocumentConstructorParamsOverrides {
            document_kind: Some(SettingsDocumentKind::Export),
            snapshot: Some(snapshot.clone()),
            ..Default::default()
        });
    let export_value: Value =
        serde_json::from_str(export_encoded.as_str()).expect("encoded export is valid JSON");
    let deps = build_import_settings_document_deps(ImportSettingsDocumentDepsOverrides::default());

    let guard = arm(ArmCaptureParams {
        targets: vec!["settings_catalogue::document_codec".to_owned()],
        max_records: 16,
    });

    // Act
    let imported_backup = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides {
            expected_kind: Some(Some(SettingsDocumentKind::Backup)),
            ..Default::default()
        }),
        ImportSettingsDocumentPayload::UntrustedBytes(backup_encoded.as_bytes().to_vec()),
    )
    .expect("backup bytes import must succeed");
    let imported_export = import_settings_document(
        &deps,
        build_import_settings_document_params(ImportSettingsDocumentParamsOverrides {
            expected_kind: Some(None),
            ..Default::default()
        }),
        ImportSettingsDocumentPayload::UntrustedJson(export_value),
    )
    .expect("export json import must succeed");
    let captured = guard.finish();

    // Assert
    assert_eq!(imported_backup.metadata(), backup_encoded.metadata());
    assert_eq!(imported_backup.admitted_snapshot(), &snapshot);
    assert!(imported_backup.has_presence_nonce());
    assert_eq!(imported_export.metadata(), export_encoded.metadata());
    assert_eq!(imported_export.admitted_snapshot(), &snapshot);
    assert!(imported_export.has_presence_nonce());

    let expected_entry_count = snapshot.entries().len().to_string();
    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.events.len(), 2);
    assert_eq!(captured.events[0].level, tracing::Level::INFO);
    assert_eq!(
        captured.events[0].field("message"),
        Some("settings_document_imported")
    );
    assert_eq!(captured.events[0].field("schema_version"), Some("v1"));
    assert_eq!(captured.events[0].field("document_kind"), Some("backup"));
    assert_eq!(captured.events[0].field("surface"), Some("cli"));
    assert_eq!(
        captured.events[0].field("entry_count"),
        Some(expected_entry_count.as_str())
    );
    assert_eq!(captured.events[1].level, tracing::Level::INFO);
    assert_eq!(
        captured.events[1].field("message"),
        Some("settings_document_imported")
    );
    assert_eq!(captured.events[1].field("schema_version"), Some("v1"));
    assert_eq!(captured.events[1].field("document_kind"), Some("export"));
    assert_eq!(captured.events[1].field("surface"), Some("cli"));
    assert_eq!(
        captured.events[1].field("entry_count"),
        Some(expected_entry_count.as_str())
    );
} // encode_and_import_round_trip_losslessly_with_telemetry
