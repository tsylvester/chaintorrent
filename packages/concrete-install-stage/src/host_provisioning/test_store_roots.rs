//! Unit tests for `provision_or_migrate_store_roots` covering all six-store-root validation, reconciliation, inner-port confinement, and receipt branches.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use cas_port::error::CasError;
use cas_port::reconcile::{build_cas_reconcile_params, build_cas_reconcile_payload};
use filesystem_port::error::FilesystemError;
use filesystem_port::reconcile::{
    ReconcileFilesystemStageDeps, build_reconcile_filesystem_stage_params,
    build_reconcile_filesystem_stage_payload,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStoreRootKind, ServiceFacilityKind,
    StorePermissionScope, StoreRootLayoutFormDescriptorConstructorParamsOverrides,
    build_store_root_layout_form_descriptor,
};
use install_stage_port::error::InstallStageDisposition;
use install_stage_port::port::{StoreRootLayoutInputOverrides, build_store_root_layout_input};
use platform_paths_port::call::build_platform_paths_call_payload;
use platform_paths_port::error::PlatformPathsError;
use storage_port::error::StorageError;

use crate::declaration::CoordinatorDeclarationError;
use crate::error::InstallCoordinatorRefusal;

use super::test_harness::{
    OwnedHostDeps, TestPortModes, build_default_cas_dispatch, build_default_storage_payload,
    build_fs_request, run_future,
};
use super::test_harness_ports::StubOutcomeMode;
use super::{
    StoreRootProvisioningParamsOverrides, StoreRootProvisioningPayload,
    build_store_root_provisioning_params, provision_or_migrate_store_roots,
};

fn make_base_payload(
    store_root_layout: install_stage_port::port::StoreRootLayoutInput,
) -> StoreRootProvisioningPayload {
    let (_cas_params, cas_payload) = build_default_cas_dispatch();
    StoreRootProvisioningPayload {
        store_root_layout,
        platform_paths_payload: build_platform_paths_call_payload(Default::default()),
        filesystem_requests: vec![
            build_fs_request(InstallStoreRootKind::Temporary),
            build_fs_request(InstallStoreRootKind::Configuration),
        ],
        storage_payload: build_default_storage_payload(),
        cas_payload,
        reconcile_lapsed_filesystem: None,
        reconcile_lapsed_cas: None,
    }
}

/// Covers: SI-05, SI-14, IC-07, BRANCH-STORE-ROOT-ASSIGNMENT-INCOMPLETE
/// Contract: provision_or_migrate_store_roots refuses incomplete six-store-root assignments ahead of path discovery or filesystem mutation.
/// Arrange: StoreRootLayoutInput omitting InstallStoreRootKind::PlaintextCas from root_target_assignments.
/// Act: invoke provision_or_migrate_store_roots.
/// Assert: returns Err(InstallCoordinatorError) with ValueRefusal, StoreRootAssignmentIncomplete(PlaintextCas), and StoresProvisioned checkpoint.
#[test]
fn store_roots_refuses_incomplete_six_root_assignment() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let params = build_store_root_provisioning_params(Default::default());
    let mut assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|r| (r, r))
            .collect();
    assignments.remove(&InstallStoreRootKind::PlaintextCas);
    let layout_input = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        root_target_assignments: Some(assignments),
        ..Default::default()
    });

    // Act
    let result = run_future(provision_or_migrate_store_roots(
        &deps,
        params,
        make_base_payload(layout_input),
    ))?;

    // Assert
    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("expected StoreRootAssignmentIncomplete".into()),
    };
    assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(
        err.checkpoint(),
        Some(InstallCheckpointKind::StoresProvisioned)
    );
    assert_eq!(
        err.refusal(),
        Some(&InstallCoordinatorRefusal::Composition(Box::new(
            InstallStageCompositionRefusal::StoreRootAssignmentIncomplete {
                missing_root: InstallStoreRootKind::PlaintextCas,
            }
        )))
    );
    assert_eq!(owned.counters.filesystem.load(Ordering::SeqCst), 0);
    Ok(())
} // store_roots_refuses_incomplete_six_root_assignment

/// Covers: SI-05, SI-14, BRANCH-STORE-ROOT-NON-COINCIDENCE-VIOLATED
/// Contract: provision_or_migrate_store_roots refuses coinciding store roots and IPC-to-store-root collisions fail-closed ahead of directory creation.
/// Arrange: one layout mapping DurableJob onto Configuration, and another setting ipc_isolated_from_store_roots = false.
/// Act: invoke provision_or_migrate_store_roots for both layouts.
/// Assert: both return ValueRefusal StoreRootNonCoincidenceViolated at StoresProvisioned with zero filesystem calls.
#[test]
fn store_roots_refuses_coincident_roots_and_ipc_collision() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let params = build_store_root_provisioning_params(Default::default());
    let mut colliding: BTreeMap<InstallStoreRootKind, InstallStoreRootKind> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|r| (r, r))
            .collect();
    colliding.insert(
        InstallStoreRootKind::DurableJob,
        InstallStoreRootKind::Configuration,
    );
    let colliding_layout = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        root_target_assignments: Some(colliding),
        ..Default::default()
    });
    let ipc_colliding_layout = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        ipc_isolated_from_store_roots: Some(false),
        ..Default::default()
    });

    // Act
    let root_collision = run_future(provision_or_migrate_store_roots(
        &deps,
        params,
        make_base_payload(colliding_layout),
    ))?;
    let ipc_collision = run_future(provision_or_migrate_store_roots(
        &deps,
        params,
        make_base_payload(ipc_colliding_layout),
    ))?;

    // Assert
    let root_err = match root_collision {
        Err(err) => err,
        Ok(_) => return Err("expected root collision refusal".into()),
    };
    assert_eq!(
        root_err.refusal(),
        Some(
            &InstallCoordinatorRefusal::StoreRootNonCoincidenceViolated {
                first_root: InstallStoreRootKind::Configuration,
                second_root: Some(InstallStoreRootKind::DurableJob),
            }
        )
    );
    let ipc_err = match ipc_collision {
        Err(err) => err,
        Ok(_) => return Err("expected IPC collision refusal".into()),
    };
    assert_eq!(
        ipc_err.refusal(),
        Some(
            &InstallCoordinatorRefusal::StoreRootNonCoincidenceViolated {
                first_root: InstallStoreRootKind::Configuration,
                second_root: None,
            }
        )
    );
    assert_eq!(owned.counters.filesystem.load(Ordering::SeqCst), 0);
    Ok(())
} // store_roots_refuses_coincident_roots_and_ipc_collision

/// Covers: SI-05, SI-06, IC-03, BRANCH-STORE-ROOT-UNPRIVILEGED-SCOPE-CONFLICT
/// Contract: provision_or_migrate_store_roots forbids ServicePrincipalScoped on any store root or IPC endpoint when an unprivileged user facility is active.
/// Arrange: unprivileged SystemdUser params paired with one layout setting OwnedCiphertext to ServicePrincipalScoped and another setting ipc_endpoint_scope to ServicePrincipalScoped.
/// Act: invoke provision_or_migrate_store_roots on both layouts.
/// Assert: both return ValueRefusal UserOnlyElevationForbidsServicePrincipalScope naming "owned_ciphertext" and "ipc_endpoint_scope".
#[test]
fn store_roots_refuses_service_principal_scope_for_unprivileged_facility()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let params = build_store_root_provisioning_params(StoreRootProvisioningParamsOverrides {
        effective_service_facility: Some(ServiceFacilityKind::SystemdUser),
        ..Default::default()
    });
    let mut root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|r| (r, StorePermissionScope::CurrentPrincipalOnly))
            .collect();
    root_scopes.insert(
        InstallStoreRootKind::OwnedCiphertext,
        StorePermissionScope::ServicePrincipalScoped,
    );
    let bad_root_layout = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        layout: Some(build_store_root_layout_form_descriptor(
            StoreRootLayoutFormDescriptorConstructorParamsOverrides {
                root_scopes: Some(root_scopes),
                ipc_endpoint_scope: Some(StorePermissionScope::CurrentPrincipalOnly),
            },
        )),
        ..Default::default()
    });
    let bad_ipc_layout = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        layout: Some(build_store_root_layout_form_descriptor(
            StoreRootLayoutFormDescriptorConstructorParamsOverrides {
                ipc_endpoint_scope: Some(StorePermissionScope::ServicePrincipalScoped),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let root_res = run_future(provision_or_migrate_store_roots(
        &deps,
        params,
        make_base_payload(bad_root_layout),
    ))?;
    let ipc_res = run_future(provision_or_migrate_store_roots(
        &deps,
        params,
        make_base_payload(bad_ipc_layout),
    ))?;

    // Assert
    let root_err = match root_res {
        Err(err) => err,
        Ok(_) => return Err("expected root scope conflict".into()),
    };
    assert_eq!(
        root_err.refusal(),
        Some(&InstallCoordinatorRefusal::Declaration(Box::new(
            CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                target: "owned_ciphertext",
            }
        )))
    );
    let ipc_err = match ipc_res {
        Err(err) => err,
        Ok(_) => return Err("expected ipc scope conflict".into()),
    };
    assert_eq!(
        ipc_err.refusal(),
        Some(&InstallCoordinatorRefusal::Declaration(Box::new(
            CoordinatorDeclarationError::UserOnlyElevationForbidsServicePrincipalScope {
                target: "ipc_endpoint_scope",
            }
        )))
    );
    Ok(())
} // store_roots_refuses_service_principal_scope_for_unprivileged_facility

/// Covers: SI-03, SI-05, SI-14, SI-16, IC-07, BRANCH-STORE-ROOT-PLATFORM-PATHS-ERROR, BRANCH-STORE-ROOT-FILESYSTEM-RECONCILE-ERROR, BRANCH-STORE-ROOT-FILESYSTEM-CALL-ERROR
/// Contract: provision_or_migrate_store_roots confines PlatformPathsError and FilesystemError unchanged and maps missing or non-port filesystem reconciliation failures to CheckpointSequenceViolation.
/// Arrange: fixtures failing platform_paths, filesystem reconcile (missing deps and empty member map), and call_filesystem.
/// Act: invoke provision_or_migrate_store_roots for each failure mode.
/// Assert: platform_paths downcasts to PlatformPathsError, filesystem call downcasts to FilesystemError, and reconcile failures return CheckpointSequenceViolation(StoresProvisioned, None).
#[test]
fn store_roots_confines_platform_paths_fs_reconcile_and_fs_call_errors()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let params = build_store_root_provisioning_params(Default::default());
    let valid_layout = build_store_root_layout_input(Default::default());

    let (pp_owned, pp_fs) = OwnedHostDeps::new(TestPortModes {
        platform_paths: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let pp_fs_deps = pp_fs.as_deps();
    let pp_deps = pp_owned.as_deps(&pp_fs_deps);

    let (mut rec_owned, rec_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let rec_fs_deps = rec_fs.as_deps();
    let rec_missing_deps = rec_owned.as_deps(&rec_fs_deps);

    let (fs_owned, fs_fail) = OwnedHostDeps::new(TestPortModes {
        filesystem: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let fs_fail_deps = fs_fail.as_deps();
    let fs_deps = fs_owned.as_deps(&fs_fail_deps);

    // Act
    let pp_res = run_future(provision_or_migrate_store_roots(
        &pp_deps,
        params,
        make_base_payload(valid_layout.clone()),
    ))?;
    let mut rec_missing_payload = make_base_payload(valid_layout.clone());
    rec_missing_payload.reconcile_lapsed_filesystem = Some((
        build_reconcile_filesystem_stage_params(Default::default()),
        build_reconcile_filesystem_stage_payload(Default::default()),
    ));
    let rec_missing_res = run_future(provision_or_migrate_store_roots(
        &rec_missing_deps,
        params,
        rec_missing_payload,
    ))?;

    rec_owned.filesystem_reconcile = Some(ReconcileFilesystemStageDeps {
        filesystem_members: BTreeMap::new(),
        idempotency_store: IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
    });
    let rec_empty_deps = rec_owned.as_deps(&rec_fs_deps);
    let mut rec_empty_payload = make_base_payload(valid_layout.clone());
    rec_empty_payload.reconcile_lapsed_filesystem = Some((
        build_reconcile_filesystem_stage_params(Default::default()),
        build_reconcile_filesystem_stage_payload(Default::default()),
    ));
    let rec_empty_res = run_future(provision_or_migrate_store_roots(
        &rec_empty_deps,
        params,
        rec_empty_payload,
    ))?;

    let fs_res = run_future(provision_or_migrate_store_roots(
        &fs_deps,
        params,
        make_base_payload(valid_layout),
    ))?;

    // Assert
    let pp_err = match pp_res {
        Err(err) => err,
        Ok(_) => return Err("expected PlatformPathsError".into()),
    };
    assert!(
        pp_err
            .downcast_inner_error_ref::<PlatformPathsError>()
            .is_some()
    );
    assert_eq!(
        pp_err.checkpoint(),
        Some(InstallCheckpointKind::StoresProvisioned)
    );

    for rec_res in [rec_missing_res, rec_empty_res] {
        let rec_err = match rec_res {
            Err(err) => err,
            Ok(_) => return Err("expected CheckpointSequenceViolation".into()),
        };
        assert_eq!(
            rec_err.refusal(),
            Some(&InstallCoordinatorRefusal::CheckpointSequenceViolation {
                expected_checkpoint: InstallCheckpointKind::StoresProvisioned,
                observed_checkpoint: None,
            })
        );
    }

    let fs_err = match fs_res {
        Err(err) => err,
        Ok(_) => return Err("expected FilesystemError".into()),
    };
    assert!(
        fs_err
            .downcast_inner_error_ref::<FilesystemError>()
            .is_some()
    );
    Ok(())
} // store_roots_confines_platform_paths_fs_reconcile_and_fs_call_errors

/// Covers: SI-05, SI-14, SI-16, SI-17, IC-07, BRANCH-STORE-ROOT-STORAGE-OR-CAS-ERROR, BRANCH-STORE-ROOT-PROVISIONED-SUCCESS
/// Contract: provision_or_migrate_store_roots confines StorageError and CasError, maps missing CAS reconcile deps to CheckpointSequenceViolation, and emits accurate StoreMigrationReceiptOutput on CleanInstall and StoreRootMigration.
/// Arrange: fixtures failing storage, missing cas_reconcile, failing cas, and all-succeeding across CleanInstall and StoreRootMigration with repointed_roots.
/// Act: invoke provision_or_migrate_store_roots for each scenario.
/// Assert: storage/CAS failures downcast cleanly, CleanInstall reports all 6 roots with preserved=false, and StoreRootMigration reports repointed_roots with preserved=true.
#[test]
fn store_roots_handles_storage_cas_errors_and_emits_receipt_on_success()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let params = build_store_root_provisioning_params(Default::default());
    let valid_layout = build_store_root_layout_input(Default::default());

    let (st_owned, st_fs) = OwnedHostDeps::new(TestPortModes {
        storage: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let st_fs_deps = st_fs.as_deps();
    let st_deps = st_owned.as_deps(&st_fs_deps);

    let (cas_owned, cas_fs) = OwnedHostDeps::new(TestPortModes {
        cas: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let cas_fs_deps = cas_fs.as_deps();
    let cas_deps = cas_owned.as_deps(&cas_fs_deps);

    let (ok_owned, ok_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let ok_fs_deps = ok_fs.as_deps();
    let ok_deps = ok_owned.as_deps(&ok_fs_deps);

    // Act
    let st_res = run_future(provision_or_migrate_store_roots(
        &st_deps,
        params,
        make_base_payload(valid_layout.clone()),
    ))?;
    let mut missing_cas_rec_payload = make_base_payload(valid_layout.clone());
    missing_cas_rec_payload.reconcile_lapsed_cas = Some((
        build_cas_reconcile_params(Default::default()),
        build_cas_reconcile_payload(Default::default()),
    ));
    let cas_rec_res = run_future(provision_or_migrate_store_roots(
        &ok_deps,
        params,
        missing_cas_rec_payload,
    ))?;
    let cas_res = run_future(provision_or_migrate_store_roots(
        &cas_deps,
        params,
        make_base_payload(valid_layout.clone()),
    ))?;

    let clean_receipt = run_future(provision_or_migrate_store_roots(
        &ok_deps,
        params,
        make_base_payload(valid_layout),
    ))??;
    let migrate_params =
        build_store_root_provisioning_params(StoreRootProvisioningParamsOverrides {
            operation: Some(InstallOperationKind::StoreRootMigration),
            ..Default::default()
        });
    let repointed = BTreeSet::from([
        InstallStoreRootKind::PlaintextCas,
        InstallStoreRootKind::OwnedCiphertext,
    ]);
    let migrate_layout = build_store_root_layout_input(StoreRootLayoutInputOverrides {
        repointed_roots: Some(repointed.clone()),
        preserve_existing_populated_stores: Some(true),
        ..Default::default()
    });
    let migrate_receipt = run_future(provision_or_migrate_store_roots(
        &ok_deps,
        migrate_params,
        make_base_payload(migrate_layout),
    ))??;

    // Assert
    let st_err = match st_res {
        Err(err) => err,
        Ok(_) => return Err("expected StorageError".into()),
    };
    assert!(st_err.downcast_inner_error_ref::<StorageError>().is_some());
    let cas_rec_err = match cas_rec_res {
        Err(err) => err,
        Ok(_) => return Err("expected missing cas_reconcile refusal".into()),
    };
    assert_eq!(
        cas_rec_err.refusal(),
        Some(&InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: InstallCheckpointKind::StoresProvisioned,
            observed_checkpoint: None,
        })
    );
    let cas_err = match cas_res {
        Err(err) => err,
        Ok(_) => return Err("expected CasError".into()),
    };
    assert!(cas_err.downcast_inner_error_ref::<CasError>().is_some());
    assert_eq!(
        clean_receipt.provisioned_or_migrated_roots,
        BTreeSet::from(InstallStoreRootKind::ALL)
    );
    assert!(!clean_receipt.existing_user_data_preserved);
    assert_eq!(migrate_receipt.provisioned_or_migrated_roots, repointed);
    assert!(migrate_receipt.existing_user_data_preserved);
    Ok(())
} // store_roots_handles_storage_cas_errors_and_emits_receipt_on_success
