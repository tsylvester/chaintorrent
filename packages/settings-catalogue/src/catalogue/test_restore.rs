//! Unit tests for `RestoreBackup` (`ST-03`, `ST-04`, `ST-05`, `ST-08`, `SI-17`, `IC-04`).

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use ipc_port::declaration::IpcCallerAuthorityTier;
use storage_port::declaration::{StorageSchemaVersion, StorageTableId};

use crate::admission::{ProposedSettingTarget, ProposedSettingUpdate, SettingValue};
use crate::declaration::{SettingIdentifier, SettingScopeIdentifier, SettingsSurfaceIdentifier};
use crate::error::{
    SettingsBackupRefusalKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::test::{
    assert_default_nonce_recovered, default_presence_nonce_wrapper, expected_catalogue_local_error,
    params_with_presence, poll_ready,
};
use super::{
    RestoreBackupRequestOverrides, SettingsBackupId, SettingsBackupIdConstructorParams,
    SettingsCatalogueOutcome, SettingsCatalogueParamsOverrides, SettingsCataloguePayload,
    UpdateSettingRequestOverrides, build_read_effective_settings_request,
    build_restore_backup_request, build_settings_catalogue_deps, build_settings_catalogue_params,
    build_update_setting_request, execute_settings_catalogue,
};

// Covers: ST-03@v2, ST-04, ST-05, ST-08, SI-17, BRANCH-CATALOGUE-RESTORE-BACKUP-MISSING-MALFORMED-OR-VERSION-REFUSED@v2
// Contract: RestoreBackup enforces ControlPrincipalWithLocalPresence and refuses missing backup manifests with BackupRestoreRefused(BackupNotFound) ahead of any active settings mutation, preserving single-use proofs by move.
// Arrange: RestoreBackup lacking presence and RestoreBackup targeting non-existent SettingsBackupId(99).
// Act: invoke execute_settings_catalogue for both cases.
// Assert: returns whole LocalPresenceRequired and BackupRestoreRefused(BackupNotFound) SettingsCatalogueError with intact presence nonce recovery.
#[test]
fn restore_backup_refuses_missing_presence_and_missing_backup() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let no_presence = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        ..Default::default()
    });
    let key1 = no_presence.idempotency_key;
    let missing_id = SettingsBackupId::try_new(SettingsBackupIdConstructorParams { id: 99 })
        .expect("backup id 99");
    let params2 = params_with_presence(1, SettingsSurfaceIdentifier::Cli);
    let key2 = params2.idempotency_key;

    // Act
    let err1 = poll_ready(execute_settings_catalogue(
        &deps,
        no_presence,
        SettingsCataloguePayload::RestoreBackup(build_restore_backup_request(Default::default())),
    ))
    .expect_err("missing presence must fail");
    let err2 = poll_ready(execute_settings_catalogue(
        &deps,
        params2,
        SettingsCataloguePayload::RestoreBackup(build_restore_backup_request(
            RestoreBackupRequestOverrides {
                backup_id: Some(missing_id),
                ..Default::default()
            },
        )),
    ))
    .expect_err("missing backup must fail");

    // Assert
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
    assert_eq!(
        err2,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            None,
            Some(StorageTableId::Settings),
            key2,
            None,
            SettingsLocalRefusalCause::BackupRestoreRefused {
                kind: SettingsBackupRefusalKind::BackupNotFound,
                schema_version: Some(StorageSchemaVersion::V1),
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err2);
} // restore_backup_refuses_missing_presence_and_missing_backup

// Covers: ST-04, ST-05, SI-17, IC-04, BRANCH-CATALOGUE-RESTORE-BACKUP-EXACT-SUCCESS@v2
// Contract: RestoreBackup reassembles the stored backup snapshot, persists a pre-restore safety backup, deletes active settings absent from the backup, and restores the exact prior setting values.
// Arrange: update UpstreamFallbackAllowed = false, then add PinLiveProjectArtifacts = false (creating backup #1 holding only UpstreamFallbackAllowed = false), then restore backup #1.
// Act: execute the updates and RestoreBackup(backup #1), then read effective settings.
// Assert: restored receipt reports restored_from_backup_id Some(1), pre_apply_backup_id Some(2), removed_override_count == 1, applied_entry_count == 1, and active settings hold only UpstreamFallbackAllowed = false.
#[test]
fn restore_backup_replaces_active_settings_exactly_and_deletes_extra_rows() {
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
    .expect("first update");
    let SettingsCatalogueOutcome::Updated(second) = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(2, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(
            UpdateSettingRequestOverrides {
                proposed_update: Some(ProposedSettingUpdate {
                    target: ProposedSettingTarget::Declared(
                        SettingIdentifier::PinLiveProjectArtifacts,
                    ),
                    value: SettingValue::BooleanToggle(false),
                }),
                ..Default::default()
            },
        )),
    ))
    .expect("second update") else {
        panic!("expected Updated");
    };
    let backup_id = second
        .pre_apply_backup_id
        .expect("second update must persist backup #1");
    assert_eq!(backup_id.get(), 1);

    // Act
    let restored = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(3, SettingsSurfaceIdentifier::Desktop),
        SettingsCataloguePayload::RestoreBackup(build_restore_backup_request(
            RestoreBackupRequestOverrides {
                backup_id: Some(backup_id),
                ..Default::default()
            },
        )),
    ))
    .expect("restore backup must succeed");
    let effective = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadEffectiveSettings(build_read_effective_settings_request(
            Default::default(),
        )),
    ))
    .expect("read effective");

    // Assert
    let SettingsCatalogueOutcome::RestoredBackup(receipt) = restored else {
        panic!("expected RestoredBackup");
    };
    assert_eq!(receipt.restored_from_backup_id, Some(backup_id));
    assert_eq!(receipt.pre_apply_backup_id.map(|b| b.get()), Some(2));
    assert_eq!(receipt.applied_entry_count, 1);
    assert_eq!(receipt.removed_override_count, 1);
    let SettingsCatalogueOutcome::EffectiveSettings(view) = effective else {
        panic!("expected EffectiveSettings");
    };
    assert_eq!(view.entries.len(), 1);
    assert_eq!(
        view.entries[&SettingIdentifier::UpstreamFallbackAllowed].effective_value,
        Some(SettingValue::BooleanToggle(false))
    );
    assert!(
        !view
            .entries
            .contains_key(&SettingIdentifier::PinLiveProjectArtifacts)
    );
} // restore_backup_replaces_active_settings_exactly_and_deletes_extra_rows
