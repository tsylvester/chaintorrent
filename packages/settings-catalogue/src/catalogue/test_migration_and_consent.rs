//! Unit tests for `PrepareStoreRootMigrationPlan` (`ST-02`, `ST-03`, `ST-04`, `ST-05`, `SI-17`).

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use ipc_port::declaration::{IpcCallerAuthorityTier, IpcPresenceConfirmationSurface};
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind, StoreRootRelocationMode};
use storage_port::declaration::{
    STORAGE_BYTES64_WIDTH, StorageCheckpointForm, StorageRootIdentifier, StorageSchemaVersion,
};

use crate::admission::{
    ValidatedStoreRootPathConstructorParamsOverrides,
    ValidatedStoreRootSetConstructorParamsOverrides, build_validated_store_root_path,
    build_validated_store_root_set,
};
use crate::declaration::{
    ConsentTraceOperationKind, SettingIdentifier, SettingScopeIdentifier, SettingsSurfaceIdentifier,
};
use crate::error::{
    CoincidingStoreRootsPair, DistinctStoreRootPair, DistinctStoreRootPairParams,
    SettingsDocumentParseFailureKind, SettingsLocalRefusalCause, SettingsMigrationRefusalKind,
    SettingsSingleUseRecoveryInput,
};

use super::test::{
    arm_catalogue_telemetry, assert_default_nonce_recovered, assert_migration_ticket_recovered,
    default_migration_ticket, default_presence_nonce_wrapper, expected_catalogue_local_error,
    params_with_presence, poll_ready, step_idempotency_key,
};
use super::{
    PrepareStoreRootMigrationPlanRequestOverrides, SETTINGS_CATALOGUE_SPAN_NAME,
    SettingsCatalogueOutcome, SettingsCatalogueParams, SettingsCatalogueParamsOverrides,
    SettingsCataloguePayload, build_prepare_store_root_migration_plan_request,
    build_read_consent_trace_request, build_settings_catalogue_deps,
    build_settings_catalogue_params, build_update_setting_request, execute_settings_catalogue,
};

fn params_with_migration_ticket(
    step: u8,
    store_root: StorageRootIdentifier,
    surface: SettingsSurfaceIdentifier,
) -> SettingsCatalogueParams {
    let key = step_idempotency_key(step, 1_700_000_000_000 + u64::from(step));
    build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        idempotency_key: Some(key),
        surface: Some(surface),
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        confirmation_surface: Some(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        presence_proof: Some(Some(
            SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(default_migration_ticket(
                store_root,
                StorageSchemaVersion::V1,
                StorageSchemaVersion::V1,
            )),
        )),
        ..Default::default()
    })
}

// Covers: ST-02, ST-03, BRANCH-CATALOGUE-MIGRATION-NON-STORE-ROOT-OR-SAME-PATH-REFUSED
// Contract: PrepareStoreRootMigrationPlan refuses non-store-root settings, identical target paths, all-zero checkpoint ids, and contradictory outer fencing tokens ahead of storage calls while recovering single-use proofs by move.
// Arrange: requests targeting (a) UpstreamFallbackAllowed, (b) current PlaintextCasRoot path, (c) zero checkpoint_id_bytes64, and (d) mismatched outer fencing_token.
// Act: invoke execute_settings_catalogue for each case.
// Assert: returns whole SettingNotStoreRoot, TargetMatchesCurrentPath, or UnexpectedFieldType SettingsCatalogueError with single-use proof recovered intact on all four cases.
#[test]
fn migration_plan_refuses_non_store_root_same_path_zero_checkpoint_and_fencing_mismatch() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let params1 = params_with_migration_ticket(
        1,
        StorageRootIdentifier::PlaintextCas,
        SettingsSurfaceIdentifier::Cli,
    );
    let key1 = params1.idempotency_key;
    let current_roots =
        build_validated_store_root_set(ValidatedStoreRootSetConstructorParamsOverrides::default());
    let same_path = current_roots.get(StoreRootKind::PlaintextCas).clone();
    let params2 = params_with_migration_ticket(
        2,
        StorageRootIdentifier::PlaintextCas,
        SettingsSurfaceIdentifier::Cli,
    );
    let key2 = params2.idempotency_key;
    let params3 = params_with_migration_ticket(
        3,
        StorageRootIdentifier::PlaintextCas,
        SettingsSurfaceIdentifier::Cli,
    );
    let key3 = params3.idempotency_key;
    let mut params_mismatch = params_with_migration_ticket(
        4,
        StorageRootIdentifier::PlaintextCas,
        SettingsSurfaceIdentifier::Cli,
    );
    let outer_token = FencingToken::initial().advance().expect("token 2");
    params_mismatch.fencing_token = Some(outer_token);
    let key4 = params_mismatch.idempotency_key;

    // Act
    let err_non_root = poll_ready(execute_settings_catalogue(
        &deps,
        params1,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(
                PrepareStoreRootMigrationPlanRequestOverrides {
                    setting: Some(SettingIdentifier::UpstreamFallbackAllowed),
                    ..Default::default()
                },
            ),
        ),
    ))
    .expect_err("non-store-root setting must fail");
    let err_same = poll_ready(execute_settings_catalogue(
        &deps,
        params2,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(
                PrepareStoreRootMigrationPlanRequestOverrides {
                    target_path: Some(same_path),
                    ..Default::default()
                },
            ),
        ),
    ))
    .expect_err("same target path must fail");
    let err_zero_cp = poll_ready(execute_settings_catalogue(
        &deps,
        params3,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(
                PrepareStoreRootMigrationPlanRequestOverrides {
                    checkpoint_id_bytes64: Some([0_u8; STORAGE_BYTES64_WIDTH]),
                    ..Default::default()
                },
            ),
        ),
    ))
    .expect_err("zero checkpoint id must fail");
    let err_fencing = poll_ready(execute_settings_catalogue(
        &deps,
        params_mismatch,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(
                PrepareStoreRootMigrationPlanRequestOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    ..Default::default()
                },
            ),
        ),
    ))
    .expect_err("fencing token mismatch must fail");

    // Assert
    let cas_ticket = || {
        Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
            default_migration_ticket(
                StorageRootIdentifier::PlaintextCas,
                StorageSchemaVersion::V1,
                StorageSchemaVersion::V1,
            ),
        ))
    };
    assert_eq!(
        err_non_root,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::UpstreamFallbackAllowed),
            None,
            key1,
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::SettingNotStoreRoot,
                setting: Some(SettingIdentifier::UpstreamFallbackAllowed),
                store_root: None,
            },
            cas_ticket(),
        )
    );
    assert_migration_ticket_recovered(err_non_root, StorageRootIdentifier::PlaintextCas);
    assert_eq!(
        err_same,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key2,
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::TargetMatchesCurrentPath,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
                store_root: Some(StorageRootIdentifier::PlaintextCas),
            },
            cas_ticket(),
        )
    );
    assert_migration_ticket_recovered(err_same, StorageRootIdentifier::PlaintextCas);
    assert_eq!(
        err_zero_cp,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key3,
            None,
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
            },
            cas_ticket(),
        )
    );
    assert_migration_ticket_recovered(err_zero_cp, StorageRootIdentifier::PlaintextCas);
    assert_eq!(
        err_fencing,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key4,
            Some(outer_token),
            SettingsLocalRefusalCause::DocumentParseFailure {
                kind: SettingsDocumentParseFailureKind::UnexpectedFieldType,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
            },
            cas_ticket(),
        )
    );
    assert_migration_ticket_recovered(err_fencing, StorageRootIdentifier::PlaintextCas);
} // migration_plan_refuses_non_store_root_same_path_zero_checkpoint_and_fencing_mismatch

// Covers: ST-02, ST-03, BRANCH-CATALOGUE-MIGRATION-COINCIDING-ROOTS-REFUSED
// Contract: PrepareStoreRootMigrationPlan refuses target paths coinciding with any of the other five ST-02 store roots ahead of any backup or checkpoint call while recovering the migration ticket by move.
// Arrange: PlaintextCasRoot migration targeting the current JobStore path.
// Act: invoke execute_settings_catalogue.
// Assert: returns whole CoincidingStoreRoots SettingsCatalogueError attributed to Desktop with intact StoreRootMigrationTicket recovery.
#[test]
fn migration_plan_refuses_coinciding_store_roots_preserving_ticket() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let current_roots =
        build_validated_store_root_set(ValidatedStoreRootSetConstructorParamsOverrides::default());
    let colliding_target =
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::PlaintextCas),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            raw_path: Some(
                current_roots
                    .get(StoreRootKind::JobStore)
                    .raw_path()
                    .to_owned(),
            ),
        });
    let params = params_with_migration_ticket(
        1,
        StorageRootIdentifier::PlaintextCas,
        SettingsSurfaceIdentifier::Desktop,
    );
    let key = params.idempotency_key;

    // Act
    let err = poll_ready(execute_settings_catalogue(
        &deps,
        params,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(
                PrepareStoreRootMigrationPlanRequestOverrides {
                    target_path: Some(colliding_target),
                    ..Default::default()
                },
            ),
        ),
    ))
    .expect_err("coinciding store root must fail");

    // Assert
    assert_eq!(
        err,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Desktop,
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key,
            None,
            SettingsLocalRefusalCause::CoincidingStoreRoots {
                pair: CoincidingStoreRootsPair::from_distinct_pair(DistinctStoreRootPairParams {
                    pair: DistinctStoreRootPair::PlaintextCasAndJobStore,
                }),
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
    assert_migration_ticket_recovered(err, StorageRootIdentifier::PlaintextCas);
} // migration_plan_refuses_coinciding_store_roots_preserving_ticket

// Covers: ST-02, ST-03, ST-05, BRANCH-CATALOGUE-MIGRATION-TICKET-MISSING-OR-MISMATCHED-REFUSED
// Contract: PrepareStoreRootMigrationPlan refuses missing XA-02 presence, missing ticket, wrong proof variant (PresenceConfirmationNonce), and wrong-root migration tickets without consuming the proof.
// Arrange: (a) ControlPrincipal without presence, (b) ControlPrincipalWithLocalPresence with None proof, (c) PresenceConfirmationNonce proof, and (d) JobStore ticket for PlaintextCasRoot migration.
// Act: invoke execute_settings_catalogue for all four cases.
// Assert: returns whole LocalPresenceRequired, MissingMigrationTicket, or MigrationTicketFormMismatch SettingsCatalogueError preserving any handed proof intact.
#[test]
fn migration_plan_refuses_missing_or_mismatched_migration_ticket() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    let no_presence = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
        ..Default::default()
    });
    let key1 = no_presence.idempotency_key;
    let missing_ticket = build_settings_catalogue_params(SettingsCatalogueParamsOverrides {
        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
        confirmation_surface: Some(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        presence_proof: Some(None),
        ..Default::default()
    });
    let key2 = missing_ticket.idempotency_key;
    let params3 = params_with_presence(1, SettingsSurfaceIdentifier::Cli);
    let key3 = params3.idempotency_key;
    let params4 = params_with_migration_ticket(
        2,
        StorageRootIdentifier::JobStore,
        SettingsSurfaceIdentifier::Cli,
    );
    let key4 = params4.idempotency_key;

    // Act
    let err1 = poll_ready(execute_settings_catalogue(
        &deps,
        no_presence,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(Default::default()),
        ),
    ))
    .expect_err("missing presence must fail");
    let err2 = poll_ready(execute_settings_catalogue(
        &deps,
        missing_ticket,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(Default::default()),
        ),
    ))
    .expect_err("missing ticket must fail");
    let err3 = poll_ready(execute_settings_catalogue(
        &deps,
        params3,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(Default::default()),
        ),
    ))
    .expect_err("nonce instead of migration ticket must fail");
    let err4 = poll_ready(execute_settings_catalogue(
        &deps,
        params4,
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(Default::default()),
        ),
    ))
    .expect_err("wrong store-root ticket must fail");

    // Assert
    assert_eq!(
        err1,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key1,
            None,
            SettingsLocalRefusalCause::LocalPresenceRequired {
                surface: SettingsSurfaceIdentifier::Cli,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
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
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key2,
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::MissingMigrationTicket,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
                store_root: Some(StorageRootIdentifier::PlaintextCas),
            },
            None,
        )
    );
    assert_eq!(
        err3,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key3,
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::MigrationTicketFormMismatch,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
                store_root: Some(StorageRootIdentifier::PlaintextCas),
            },
            Some(SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(
                default_presence_nonce_wrapper(),
            )),
        )
    );
    assert_default_nonce_recovered(err3);
    assert_eq!(
        err4,
        expected_catalogue_local_error(
            SettingsSurfaceIdentifier::Cli,
            Some(SettingIdentifier::PlaintextCasRoot),
            None,
            key4,
            None,
            SettingsLocalRefusalCause::MigrationPlanRefused {
                kind: SettingsMigrationRefusalKind::MigrationTicketFormMismatch,
                setting: Some(SettingIdentifier::PlaintextCasRoot),
                store_root: Some(StorageRootIdentifier::PlaintextCas),
            },
            Some(SettingsSingleUseRecoveryInput::StoreRootMigrationTicket(
                default_migration_ticket(
                    StorageRootIdentifier::JobStore,
                    StorageSchemaVersion::V1,
                    StorageSchemaVersion::V1,
                ),
            )),
        )
    );
    assert_migration_ticket_recovered(err4, StorageRootIdentifier::JobStore);
} // migration_plan_refuses_missing_or_mismatched_migration_ticket

// Covers: ST-02, ST-03, ST-04, ST-05, SI-17, BRANCH-CATALOGUE-MIGRATION-PLAN-PREPARED-SUCCESS
// Contract: PrepareStoreRootMigrationPlan persists a pre-migration backup when rows exist, executes PrepareMigration through storage-port consuming the migration ticket, appends a RepointStoreRoot consent_trace row, and returns paired CommitMigration/RollbackCheckpoint forms and relocation_mode.
// Arrange: store with one persisted setting, plus valid PrepareStoreRootMigrationPlan requests for PlaintextCasRoot (OnlineMigrationJob) and TemporaryRoot (table-free fallback + RequiresDaemonRestart).
// Act: invoke execute_settings_catalogue for both store roots under armed telemetry capture, then read consent_trace.
// Assert: both return StoreRootMigrationPrepared with matching checkpoint forms, non-None pre_migration_backup_id, durable RepointStoreRoot consent_trace rows, and correct requires_daemon_restart flags.
#[test]
fn migration_plan_prepares_checkpoint_backup_and_repoint_consent_trace() {
    // Arrange
    let deps = build_settings_catalogue_deps(Default::default());
    poll_ready(execute_settings_catalogue(
        &deps,
        params_with_presence(1, SettingsSurfaceIdentifier::Cli),
        SettingsCataloguePayload::UpdateSetting(build_update_setting_request(Default::default())),
    ))
    .expect("seed setting");
    let temp_target =
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::Temporary),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            raw_path: Some("/var/lib/chaintorrent/tmp_relocated".to_owned()),
        });
    let guard = arm_catalogue_telemetry();

    // Act
    let out_cas = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_migration_ticket(
            2,
            StorageRootIdentifier::PlaintextCas,
            SettingsSurfaceIdentifier::Desktop,
        ),
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(Default::default()),
        ),
    ))
    .expect("PlaintextCasRoot migration plan must succeed");
    let out_temp = poll_ready(execute_settings_catalogue(
        &deps,
        params_with_migration_ticket(
            3,
            StorageRootIdentifier::Temporary,
            SettingsSurfaceIdentifier::Cli,
        ),
        SettingsCataloguePayload::PrepareStoreRootMigrationPlan(
            build_prepare_store_root_migration_plan_request(
                PrepareStoreRootMigrationPlanRequestOverrides {
                    setting: Some(SettingIdentifier::TemporaryRoot),
                    target_path: Some(temp_target),
                    fencing_token: Some(FencingToken::initial().advance().expect("token 2")),
                    checkpoint_id_bytes64: Some([0x8B_u8; STORAGE_BYTES64_WIDTH]),
                    ..Default::default()
                },
            ),
        ),
    ))
    .expect("TemporaryRoot migration plan must succeed via settings fallback schemas");
    let captured = guard.finish();
    let trace_out = poll_ready(execute_settings_catalogue(
        &deps,
        build_settings_catalogue_params(Default::default()),
        SettingsCataloguePayload::ReadConsentTrace(build_read_consent_trace_request(
            Default::default(),
        )),
    ))
    .expect("read consent trace");

    // Assert
    assert_eq!(
        captured
            .spans
            .iter()
            .filter(|s| s.name == SETTINGS_CATALOGUE_SPAN_NAME)
            .count(),
        2
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("outcome") == Some("ok")
                && e.field("operation") == Some("prepare_store_root_migration_plan"))
    );

    let SettingsCatalogueOutcome::StoreRootMigrationPrepared(plan_cas) = out_cas else {
        panic!("expected StoreRootMigrationPrepared");
    };
    assert_eq!(plan_cas.setting, SettingIdentifier::PlaintextCasRoot);
    assert_eq!(plan_cas.store_root_kind, StoreRootKind::PlaintextCas);
    assert_eq!(plan_cas.storage_root, StorageRootIdentifier::PlaintextCas);
    assert_eq!(
        plan_cas.relocation_mode,
        StoreRootRelocationMode::RepointableMigrationRequired
    );
    assert!(!plan_cas.requires_daemon_restart);
    assert_eq!(plan_cas.pre_migration_backup_id.map(|b| b.get()), Some(1));
    assert_eq!(
        plan_cas.prepared_checkpoint_form,
        StorageCheckpointForm::PrepareMigration {
            store_root: StorageRootIdentifier::PlaintextCas,
            source_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        }
    );
    assert_eq!(
        plan_cas.commit_checkpoint_form,
        StorageCheckpointForm::CommitMigration {
            store_root: StorageRootIdentifier::PlaintextCas,
            source_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        }
    );
    assert_eq!(
        plan_cas.rollback_checkpoint_form,
        StorageCheckpointForm::RollbackCheckpoint {
            store_root: StorageRootIdentifier::PlaintextCas,
            target_version: StorageSchemaVersion::V1,
        }
    );

    let SettingsCatalogueOutcome::StoreRootMigrationPrepared(plan_temp) = out_temp else {
        panic!("expected StoreRootMigrationPrepared");
    };
    assert_eq!(plan_temp.storage_root, StorageRootIdentifier::Temporary);
    assert_eq!(
        plan_temp.relocation_mode,
        StoreRootRelocationMode::RepointableMigrationWithRestart
    );
    assert!(plan_temp.requires_daemon_restart);

    let SettingsCatalogueOutcome::ConsentTrace(trace_view) = trace_out else {
        panic!("expected ConsentTrace");
    };
    assert!(trace_view.events.iter().any(|ev| {
        ev.event_id == plan_cas.consent_trace_event_id
            && ev.operation == ConsentTraceOperationKind::RepointStoreRoot
            && ev.setting == Some(SettingIdentifier::PlaintextCasRoot)
    }));
    assert!(trace_view.events.iter().any(|ev| {
        ev.event_id == plan_temp.consent_trace_event_id
            && ev.operation == ConsentTraceOperationKind::RepointStoreRoot
            && ev.setting == Some(SettingIdentifier::TemporaryRoot)
    }));
} // migration_plan_prepares_checkpoint_backup_and_repoint_consent_trace
