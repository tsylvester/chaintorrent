//! Unit tests for `apply_or_restore_redirect` covering uninstall skip, declined/absent no-op, missing backup refusal, lapsed reconciliation, dispatch/port errors, and forward/restore receipt emission.

use std::sync::atomic::Ordering;

use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, RedirectFormDescriptor, RedirectScopeKind,
    SupportedPackageManager,
};
use install_stage_port::error::InstallStageDisposition;
use install_stage_port::port::{RedirectConfigInputOverrides, build_redirect_config_input};
use protocol_products::merkle_commitment::build_merkle_root;
use redirect_port::error::RedirectError;
use redirect_port::reconcile::{build_redirect_reconcile_params, build_redirect_reconcile_payload};

use crate::error::InstallCoordinatorRefusal;

use super::test_harness::{
    OwnedHostDeps, TestPortModes, build_default_redirect_dispatch, run_future,
};
use super::test_harness_ports::StubOutcomeMode;
use super::{
    RedirectProvisioningParamsOverrides, RedirectProvisioningPayload, apply_or_restore_redirect,
    build_redirect_provisioning_params,
};

/// Covers: SI-07, SI-18, IC-06, BRANCH-REDIRECT-UNINSTALL-SKIP-RESTORE, BRANCH-REDIRECT-DECLINED-OR-ABSENT
/// Contract: apply_or_restore_redirect returns Ok(None) with zero redirect port mutations when uninstall skips restoration, or when forward redirect is absent or DeclinedNoMutation.
/// Arrange: uninstall params with restore_package_manager_config=false, and CleanInstall params with None and DeclinedNoMutation redirect_config.
/// Act: invoke apply_or_restore_redirect across all three no-op scenarios.
/// Assert: all three return Ok(None) and redirect call counter remains 0.
#[test]
fn redirect_skips_mutation_on_uninstall_no_restore_absent_or_declined()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let uninstall_params =
        build_redirect_provisioning_params(RedirectProvisioningParamsOverrides {
            operation: Some(InstallOperationKind::StatePreservingUninstall),
            fallback_scope: Some(RedirectScopeKind::User),
        });
    let clean_params = build_redirect_provisioning_params(Default::default());

    // Act
    let skip_uninstall = run_future(apply_or_restore_redirect(
        &deps,
        uninstall_params,
        RedirectProvisioningPayload {
            redirect_config: None,
            restore_package_manager_config: false,
            prior_backup_snapshot_root: None,
            redirect_dispatch: Some(build_default_redirect_dispatch()),
            reconcile_lapsed_redirect: None,
        },
    ))??;
    let absent = run_future(apply_or_restore_redirect(
        &deps,
        clean_params,
        RedirectProvisioningPayload {
            redirect_config: None,
            restore_package_manager_config: false,
            prior_backup_snapshot_root: None,
            redirect_dispatch: None,
            reconcile_lapsed_redirect: None,
        },
    ))??;
    let declined = run_future(apply_or_restore_redirect(
        &deps,
        clean_params,
        RedirectProvisioningPayload {
            redirect_config: Some(build_redirect_config_input(RedirectConfigInputOverrides {
                form: Some(RedirectFormDescriptor::DeclinedNoMutation),
                ..Default::default()
            })),
            restore_package_manager_config: false,
            prior_backup_snapshot_root: None,
            redirect_dispatch: None,
            reconcile_lapsed_redirect: None,
        },
    ))??;

    // Assert
    assert!(skip_uninstall.is_none());
    assert!(absent.is_none());
    assert!(declined.is_none());
    assert_eq!(owned.counters.redirect.load(Ordering::SeqCst), 0);
    Ok(())
} // redirect_skips_mutation_on_uninstall_no_restore_absent_or_declined

/// Covers: SI-07, SI-08, SI-18, IC-06, BRANCH-REDIRECT-BACKUP-MISSING
/// Contract: apply_or_restore_redirect refuses accepted forward redirect or uninstall restoration when prior_backup_snapshot_root is None.
/// Arrange: accepted Project-scope forward redirect and uninstall restore with fallback_scope=Workspace, both with prior_backup_snapshot_root=None.
/// Act: invoke apply_or_restore_redirect for both payloads.
/// Assert: both return ValueRefusal RedirectBackupMissing carrying their respective scopes at RedirectApplied checkpoint.
#[test]
fn redirect_refuses_mutation_or_restore_without_backup_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let clean_params = build_redirect_provisioning_params(Default::default());
    let uninstall_params =
        build_redirect_provisioning_params(RedirectProvisioningParamsOverrides {
            operation: Some(InstallOperationKind::StatePreservingUninstall),
            fallback_scope: Some(RedirectScopeKind::Workspace),
        });

    // Act
    let forward_res = run_future(apply_or_restore_redirect(
        &deps,
        clean_params,
        RedirectProvisioningPayload {
            redirect_config: Some(build_redirect_config_input(RedirectConfigInputOverrides {
                form: Some(RedirectFormDescriptor::AcceptedWithBackup {
                    package_manager: SupportedPackageManager::Npm,
                    scope: RedirectScopeKind::Project,
                }),
                ..Default::default()
            })),
            restore_package_manager_config: false,
            prior_backup_snapshot_root: None,
            redirect_dispatch: Some(build_default_redirect_dispatch()),
            reconcile_lapsed_redirect: None,
        },
    ))?;
    let restore_res = run_future(apply_or_restore_redirect(
        &deps,
        uninstall_params,
        RedirectProvisioningPayload {
            redirect_config: None,
            restore_package_manager_config: true,
            prior_backup_snapshot_root: None,
            redirect_dispatch: Some(build_default_redirect_dispatch()),
            reconcile_lapsed_redirect: None,
        },
    ))?;

    // Assert
    let forward_err = match forward_res {
        Err(err) => err,
        Ok(_) => return Err("expected RedirectBackupMissing on forward redirect".into()),
    };
    assert_eq!(
        forward_err.disposition(),
        InstallStageDisposition::ValueRefusal
    );
    assert_eq!(
        forward_err.checkpoint(),
        Some(InstallCheckpointKind::RedirectApplied)
    );
    assert_eq!(
        forward_err.refusal(),
        Some(&InstallCoordinatorRefusal::RedirectBackupMissing {
            scope: RedirectScopeKind::Project,
        })
    );
    let restore_err = match restore_res {
        Err(err) => err,
        Ok(_) => return Err("expected RedirectBackupMissing on uninstall restore".into()),
    };
    assert_eq!(
        restore_err.refusal(),
        Some(&InstallCoordinatorRefusal::RedirectBackupMissing {
            scope: RedirectScopeKind::Workspace,
        })
    );
    Ok(())
} // redirect_refuses_mutation_or_restore_without_backup_snapshot

/// Covers: SI-07, SI-08, SI-18, IC-06, IC-07, BRANCH-REDIRECT-RECONCILE-LAPSED-ERROR, BRANCH-REDIRECT-DISPATCH-MISSING-OR-PORT-ERROR
/// Contract: apply_or_restore_redirect maps missing redirect reconcile deps to CheckpointSequenceViolation, refuses missing redirect_dispatch with RedirectBackupMissing, and confines RedirectError unchanged on port failure.
/// Arrange: accepted redirect payloads with backup root across missing reconcile deps, missing redirect_dispatch, and failing call_redirect.
/// Act: invoke apply_or_restore_redirect for all three error cases.
/// Assert: missing reconcile returns CheckpointSequenceViolation, missing dispatch returns RedirectBackupMissing, and failing call_redirect downcasts to RedirectError.
#[test]
fn redirect_handles_reconcile_missing_dispatch_and_port_errors()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (ok_owned, ok_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let ok_fs_deps = ok_fs.as_deps();
    let ok_deps = ok_owned.as_deps(&ok_fs_deps);

    let (fail_owned, fail_fs) = OwnedHostDeps::new(TestPortModes {
        redirect: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let fail_fs_deps = fail_fs.as_deps();
    let fail_deps = fail_owned.as_deps(&fail_fs_deps);

    let params = build_redirect_provisioning_params(Default::default());
    let snapshot_root = build_merkle_root(Default::default());
    let accepted_cfg = build_redirect_config_input(RedirectConfigInputOverrides {
        form: Some(RedirectFormDescriptor::AcceptedWithBackup {
            package_manager: SupportedPackageManager::Npm,
            scope: RedirectScopeKind::User,
        }),
        ..Default::default()
    });

    // Act
    let rec_res = run_future(apply_or_restore_redirect(
        &ok_deps,
        params,
        RedirectProvisioningPayload {
            redirect_config: Some(accepted_cfg),
            restore_package_manager_config: false,
            prior_backup_snapshot_root: Some(snapshot_root),
            redirect_dispatch: Some(build_default_redirect_dispatch()),
            reconcile_lapsed_redirect: Some((
                build_redirect_reconcile_params(Default::default()),
                build_redirect_reconcile_payload(Default::default()),
            )),
        },
    ))?;
    let missing_dispatch_res = run_future(apply_or_restore_redirect(
        &ok_deps,
        params,
        RedirectProvisioningPayload {
            redirect_config: Some(accepted_cfg),
            restore_package_manager_config: false,
            prior_backup_snapshot_root: Some(snapshot_root),
            redirect_dispatch: None,
            reconcile_lapsed_redirect: None,
        },
    ))?;
    let port_fail_res = run_future(apply_or_restore_redirect(
        &fail_deps,
        params,
        RedirectProvisioningPayload {
            redirect_config: Some(accepted_cfg),
            restore_package_manager_config: false,
            prior_backup_snapshot_root: Some(snapshot_root),
            redirect_dispatch: Some(build_default_redirect_dispatch()),
            reconcile_lapsed_redirect: None,
        },
    ))?;

    // Assert
    let rec_err = match rec_res {
        Err(err) => err,
        Ok(_) => return Err("expected CheckpointSequenceViolation".into()),
    };
    assert_eq!(
        rec_err.refusal(),
        Some(&InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: InstallCheckpointKind::RedirectApplied,
            observed_checkpoint: None,
        })
    );
    let disp_err = match missing_dispatch_res {
        Err(err) => err,
        Ok(_) => return Err("expected RedirectBackupMissing".into()),
    };
    assert_eq!(
        disp_err.refusal(),
        Some(&InstallCoordinatorRefusal::RedirectBackupMissing {
            scope: RedirectScopeKind::User,
        })
    );
    let port_err = match port_fail_res {
        Err(err) => err,
        Ok(_) => return Err("expected RedirectError".into()),
    };
    assert!(
        port_err
            .downcast_inner_error_ref::<RedirectError>()
            .is_some()
    );
    assert_eq!(
        port_err.checkpoint(),
        Some(InstallCheckpointKind::RedirectApplied)
    );
    Ok(())
} // redirect_handles_reconcile_missing_dispatch_and_port_errors

/// Covers: SI-07, SI-08, SI-18, IC-06, BRANCH-REDIRECT-APPLIED-OR-RESTORED-SUCCESS
/// Contract: apply_or_restore_redirect emits RedirectBackupReceiptOutput with Some(form) and restored=false on forward apply, and None form and restored=true on uninstall restore.
/// Arrange: succeeding redirect deps, backup snapshot root, accepted forward redirect payload, and uninstall restore payload.
/// Act: invoke apply_or_restore_redirect for both forward apply and uninstall restore.
/// Assert: both emit Some(RedirectBackupReceiptOutput) with backup_snapshot_required=true and matching snapshot_root, and distinct redirect_form and restored_prior_configuration flags.
#[test]
fn redirect_emits_backup_receipt_on_forward_apply_and_uninstall_restore()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let snapshot_root = build_merkle_root(Default::default());
    let accepted_form = RedirectFormDescriptor::AcceptedWithBackup {
        package_manager: SupportedPackageManager::Npm,
        scope: RedirectScopeKind::User,
    };
    let clean_params = build_redirect_provisioning_params(Default::default());
    let uninstall_params =
        build_redirect_provisioning_params(RedirectProvisioningParamsOverrides {
            operation: Some(InstallOperationKind::StatePreservingUninstall),
            fallback_scope: Some(RedirectScopeKind::User),
        });

    // Act
    let forward_receipt = run_future(apply_or_restore_redirect(
        &deps,
        clean_params,
        RedirectProvisioningPayload {
            redirect_config: Some(build_redirect_config_input(RedirectConfigInputOverrides {
                form: Some(accepted_form),
                ..Default::default()
            })),
            restore_package_manager_config: false,
            prior_backup_snapshot_root: Some(snapshot_root),
            redirect_dispatch: Some(build_default_redirect_dispatch()),
            reconcile_lapsed_redirect: None,
        },
    ))??;
    let restore_receipt = run_future(apply_or_restore_redirect(
        &deps,
        uninstall_params,
        RedirectProvisioningPayload {
            redirect_config: None,
            restore_package_manager_config: true,
            prior_backup_snapshot_root: Some(snapshot_root),
            redirect_dispatch: Some(build_default_redirect_dispatch()),
            reconcile_lapsed_redirect: None,
        },
    ))??;

    // Assert
    let fwd = match forward_receipt {
        Some(r) => r,
        None => return Err("expected Some(RedirectBackupReceiptOutput) on forward".into()),
    };
    assert_eq!(fwd.redirect_form, Some(accepted_form));
    assert!(fwd.backup_snapshot_required);
    assert_eq!(fwd.backup_snapshot_root, snapshot_root);
    assert!(!fwd.restored_prior_configuration);

    let rst = match restore_receipt {
        Some(r) => r,
        None => return Err("expected Some(RedirectBackupReceiptOutput) on restore".into()),
    };
    assert_eq!(rst.redirect_form, None);
    assert!(rst.backup_snapshot_required);
    assert_eq!(rst.backup_snapshot_root, snapshot_root);
    assert!(rst.restored_prior_configuration);
    assert_eq!(owned.counters.redirect.load(Ordering::SeqCst), 2);
    Ok(())
} // redirect_emits_backup_receipt_on_forward_apply_and_uninstall_restore
