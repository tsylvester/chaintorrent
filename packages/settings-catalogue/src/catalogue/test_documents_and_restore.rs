//! Unit tests for `ExportSettings` and `ImportSettings` (`ST-03`, `ST-04`, `ST-05`, `ST-08`, `IC-04`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use ipc_port::declaration::IpcCallerAuthorityTier;
use storage_port::declaration::{StorageRootIdentifier, StorageSchemaVersion, StorageTableId};

use crate::admission::{ProposedSettingTarget, ProposedSettingUpdate, SettingValue};
use crate::declaration::{SettingIdentifier, SettingScopeIdentifier, SettingsSurfaceIdentifier};
use crate::document_codec::{
    DocumentCeilingPresetParams, ImportSettingsDocumentPayload, SettingsDocumentByteCeiling,
    SettingsDocumentCeilingPreset, SettingsDocumentKind,
};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::test::{
    arm_catalogue_telemetry, assert_default_nonce_recovered, assert_migration_ticket_recovered,
    default_migration_ticket, default_presence_nonce_wrapper, expected_catalogue_local_error,
    params_with_presence, poll_ready,
};
use super::{
    ExportSettingsRequest, ImportSettingsRequestOverrides, SETTINGS_CATALOGUE_SPAN_NAME,
    SettingsCatalogueOutcome, SettingsCatalogueParamsOverrides, SettingsCataloguePayload,
    UpdateSettingRequestOverrides, build_export_settings_request, build_import_settings_request,
    build_read_effective_settings_request, build_settings_catalogue_deps,
    build_settings_catalogue_params, build_update_setting_request, execute_settings_catalogue,
};

// Covers: ST-03, ST-04, ST-08, BRANCH-CATALOGUE-EXPORT-EMPTY-OR-ENCODE-REFUSED
// Contract: ExportSettings refuses empty persisted storage and byte-ceiling overflows fail-closed with zero storage writes.
// Arrange: empty store for empty-export check, then a multi-setting store exported under Minimum256B ceiling.
// Act: invoke ExportSettings on empty store and under Minimum256B ceiling.
// Assert: empty store fails with whole EmptyDocument SettingsCatalogueError; tight ceiling fails with DocumentCeilingExceeded.
#[test]
fn export_settings_refuses_empty_store_and_ceiling_exceeded() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let empty_params = build_settings_catalogue_params(Default::default());
    let empty_key = empty_params.idempotency_key;
    let seed = BTreeMap::from([
        (
            SettingIdentifier::PinLiveProjectArtifacts,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::WarnBeforeNonReauthorizableEviction,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::UpstreamFallbackAllowed,
            SettingValue::BooleanToggle(false),
        ),
        (
            SettingIdentifier::SeedingPauseOnBattery,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::SeedingPauseOnMeteredConnection,
            SettingValue::BooleanToggle(true),
        ),
        (
            SettingIdentifier::NetworkPeerEncryptionRequired,
            SettingValue::BooleanToggle(true),
        ),
    ]);
    let tight = SettingsDocumentByteCeiling::from_preset(DocumentCeilingPresetParams {
        preset: SettingsDocumentCeilingPreset::Minimum256B,
    });

    // Act
    let empty_err = poll_ready(execute_settings_catalogue(
        &deps,
        empty_params,
        SettingsCataloguePayload::ExportSettings(build_export_settings_request(Default::default())),
    ))
    .expect_err("empty export must fail");
    poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::InitializeOrReinstall(super::InitializeOrReinstallRequest {
            default_values: seed,
            onboarding_overrides: crate::admission::ProposedSettingsSnapshot {
                entries: BTreeMap::new(),
                extra_targets: Vec::new(),
            },
            initial_consents: Vec::new(),
            target_schema_version: StorageSchemaVersion::V1,
        }),
    ))
    .expect("seed must succeed");
    let SettingsCatalogueOutcome::Exported(full_doc) = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ExportSettings(build_export_settings_request(Default::default())),
    ))
    .expect("seeded export fits default ceiling") else {
        panic!("expected Exported");
    };
    let expected_actual_bytes = full_doc.as_bytes().len();
    let ceil_err = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ExportSettings(ExportSettingsRequest {
            max_document_bytes: tight,
        }),
    ))
    .expect_err("tight ceiling export must fail");

    // Assert
    assert_eq!(
        empty_err,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            Some(StorageTableId::Settings),
            empty_key,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::EmptyDocument,
                setting: None,
            },
            None,
        )
    );
    assert_eq!(
        ceil_err,
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::DocumentCeilingExceeded {
                actual_bytes: expected_actual_bytes,
                max_bytes: tight.max_bytes(),
            },
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Unscoped {
                        scope: None,
                        consent_item: None,
                        store_root: None,
                    },
                    surface: Some(SettingsSurfaceIdentifier::Cli),
                    consent_operation: None,
                    table_id: None,
                    stage_idempotency_key: None,
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: None,
        })
    );
} // export_settings_refuses_empty_store_and_ceiling_exceeded

// Covers: ST-04, ST-05, ST-08, IC-04, BRANCH-CATALOGUE-EXPORT-SUCCESS
// Contract: ExportSettings emits an identical secret-free V1 Export JSON document across Cli, Desktop, VscodeExtension, and Ipc stamped with the validated ClockTimestampProduct timestamp.
// Arrange: store with persisted UpstreamFallbackAllowed = false.
// Act: invoke ExportSettings across all four surfaces with identical timestamp_product.
// Assert: all four surfaces return identical EncodedSettingsDocument with document_kind == Export and entry_count == 1.
#[test]
fn export_settings_produces_identical_secret_free_v1_json_across_surfaces() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::UpstreamFallbackAllowed,
                    ),
                    value: SettingValue::BooleanToggle(false),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("update must succeed");

    // Act
    let mut docs = Vec::new();
    for surface in SettingsSurfaceIdentifier::ALL {
        let out = poll_ready(execute_settings_catalogue(
            &deps,
            build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
                surface: Some(surface),
                ..Default::default()
            }),
            SettingsCataloguePayload::ExportSettings(build_export_settings_request(
                Default::default(),
            )),
        ))
        .expect("export must succeed");
        let SettingsCatalogueOutcome::Exported(doc) = out else {
            panic!("expected Exported");
        };
        docs.push(doc);
    }

    // Assert
    for doc in &docs[1..] {
        assert_eq!(&docs[0], doc);
    }
    assert_eq!(
        docs[0].metadata().document_kind,
        SettingsDocumentKind::Export
    );
    assert_eq!(docs[0].entry_count(), 1);
    assert!(docs[0].as_str().contains("upstream_fallback_allowed"));
} // export_settings_produces_identical_secret_free_v1_json_across_surfaces

// Covers: ST-03, ST-04, ST-05, ST-08, IC-04, BRANCH-CATALOGUE-IMPORT-PRESENCE-OR-DOCUMENT-CODEC-REFUSED
// Contract: ImportSettings enforces ControlPrincipalWithLocalPresence and delegates pre-parse ceiling, secret-scan, version, and admission checks to import_document ahead of any storage call, preserving single-use proofs by move.
// Arrange: ImportSettings lacking presence, ImportSettings with StoreRootMigrationTicket, and ImportSettings with secret-bearing JSON bytes.
// Act: invoke execute_settings_catalogue for each invalid case.
// Assert: returns whole LocalPresenceRequired or SecretMaterialRefused SettingsCatalogueError with preserves_no_side_effect_guarantee() == true and intact single-use proof recovery.
#[test]
fn import_settings_refuses_missing_presence_wrong_ticket_and_secret_payloads() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let no_presence = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        ..Default::default()
    });
    let key1 = no_presence.idempotency_key;
    let wrong_ticket = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        confirmation_surface: Some(Some(
            ipc_port::declaration::IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        )),
        presence_proof: Some(Some(
            SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(default_migration_ticket(
                StorageRootIdentifier::PlaintextCas,
                StorageSchemaVersion::V1,
                StorageSchemaVersion::V1,
            )),
        )),
        ..Default::default()
    });
    let key2 = wrong_ticket.idempotency_key;
    let secret_bytes = br#"{"schema_version":"v1","document_kind":"export","exported_at_unix_millis":1700000000000,"entries":[{"key":"private_key","value":"deadbeef"}]}"#.to_vec();
    let params3 = params_with_presence(1, SettingsSurfaceIdentifier::Desktop);
    let key3 = params3.idempotency_key;

    // Act
    let err1 = poll_ready(execute_settings_catalogue(
        &deps,
        no_presence,
        SettingsCataloguePayload::ImportSettings(build_import_settings_request(Default::default())),
    ))
    .expect_err("missing presence must fail");
    let err2 = poll_ready(execute_settings_catalogue(
        &deps,
        wrong_ticket,
        SettingsCataloguePayload::ImportSettings(build_import_settings_request(Default::default())),
    ))
    .expect_err("ticket on import must fail");
    let err3 = poll_ready(execute_settings_catalogue(
        &deps,
        params3,
        SettingsCataloguePayload::ImportSettings(build_import_settings_request(
            ImportSettingsRequestOverrides {
                document_payload: Some(ImportSettingsDocumentPayload::UntrustedBytes(secret_bytes)),
                ..Default::default()
            },
        )),
    ))
    .expect_err("secret-bearing import must fail");

    // Assert
    assert!(err1.preserves_no_side_effect_guarantee());
    assert_eq!(
        err1,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key1,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: None,
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            None,
        )
    );
    assert!(err2.preserves_no_side_effect_guarantee());
    assert_eq!(
        err2,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            None,
            key2,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: None,
                scope: Some(SettingScopeIdentifier::Machine),
                required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            },
            Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
                default_migration_ticket(
                    StorageRootIdentifier::PlaintextCas,
                    StorageSchemaVersion::V1,
                    StorageSchemaVersion::V1,
                ),
            )),
        )
    );
    assert_migration_ticket_recovered(err2, StorageRootIdentifier::PlaintextCas);
    assert!(err3.preserves_no_side_effect_guarantee());
    assert_eq!(
        err3,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Desktop,
            None,
            None,
            key3,
            None,
            SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: None,
                custody_class: None,
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err3);
} // import_settings_refuses_missing_presence_wrong_ticket_and_secret_payloads

// Covers: ST-03, ST-04, ST-05, ST-08, IC-04, BRANCH-CATALOGUE-IMPORT-BACKUP-APPLY-AND-TRACE-SUCCESS
// Contract: ImportSettings persists a pre-apply backup when existing rows are present, upserts all admitted entries with is_user_override == true, appends an ImportSettings consent_trace row, and emits telemetry.
// Arrange: store with existing PinLiveProjectArtifacts = true, plus exported JSON containing UpstreamFallbackAllowed = false.
// Act: export from source store, then import into target store under armed telemetry capture.
// Assert: target receipt reports pre_apply_backup_id Some(1), restored_from_backup_id None, applied_entry_count == 1, and effective settings hold both rows.
#[test]
fn import_settings_creates_pre_apply_backup_applies_entries_and_records_trace() {
    // Arrange
    let source = build_settings_catalogue_deps(Default::default());
    poll_ready(execute_settings_catalogue(
        &source,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::UpstreamFallbackAllowed,
                    ),
                    value: SettingValue::BooleanToggle(false),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("source update");
    let SettingsCatalogueOutcome::Exported(exported) = poll_ready(execute_settings_catalogue(
        &source,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ExportSettings(build_export_settings_request(Default::default())),
    ))
    .expect("source export") else {
        panic!("expected Exported");
    };

    let target = build_settings_catalogue_deps(Default::default());
    poll_ready(execute_settings_catalogue(
        &target,
        params_with_presence(2, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::PinLiveProjectArtifacts,
                    ),
                    value: SettingValue::BooleanToggle(true),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("target pre-existing update");
    let guard = arm_catalogue_telemetry();

    // Act
    let imported = poll_ready(execute_settings_catalogue(
        &target,
        params_with_presence(3, SettingsSurfaceIdentifier::Desktop),
        SettingsCataloguePayload::ImportSettings(build_import_settings_request(
            ImportSettingsRequestOverrides {
                expected_kind: Some(Some(SettingsDocumentKind::Export)),
                document_payload: Some(ImportSettingsDocumentPayload::UntrustedBytes(
                    exported.as_bytes().to_vec(),
                )),
                ..Default::default()
            },
        )),
    ))
    .expect("import must succeed");
    let captured = guard.finish();
    let effective = poll_ready(execute_settings_catalogue(
        &target,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect("read effective");

    // Assert
    let SettingsCatalogueOutcome::Imported(receipt) = imported else {
        panic!("expected Imported");
    };
    assert_eq!(receipt.pre_apply_backup_id.map(|b| b.get()), Some(1));
    assert_eq!(receipt.restored_from_backup_id, None);
    assert_eq!(receipt.applied_entry_count, 1);
    assert_eq!(receipt.removed_override_count, 0);
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == SETTINGS_CATALOGUE_SPAN_NAME)
    );
    assert!(captured.events.iter().any(
        |e| e.field("outcome") == Some("ok") && e.field("operation") == Some("import_settings")
    ));
    let SettingsCatalogueOutcome::EffectiveSettings(view) = effective else {
        panic!("expected EffectiveSettings");
    };
    assert_eq!(view.entries.len(), 2);
    assert_eq!(
        view.entries[&SettingIdentifier::UpstreamFallbackAllowed].effective_value,
        Some(SettingValue::BooleanToggle(false))
    );
} // import_settings_creates_pre_apply_backup_applies_entries_and_records_trace
