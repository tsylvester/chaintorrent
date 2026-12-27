//! Unit tests for `manage_service_and_firewall` covering service-action ceilings, uninstall confirmation, lapsed-lease reconciliations, lifecycle calls, uninstall teardown/preservation, and consented firewall rules.

use std::sync::atomic::Ordering;

use cas_port::error::CasError;
use credential_store_port::error::CredentialStoreError;
use credential_store_port::reconcile::{
    build_credential_store_reconcile_params, build_credential_store_reconcile_payload,
};
use firewall_port::error::FirewallError;
use firewall_port::reconcile::{build_reconcile_firewall_params, build_reconcile_firewall_payload};
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageInputSlot, ServiceLifecycleAction,
    UninstallPreservationPolicy,
};
use install_stage_port::error::InstallStageDisposition;
use install_stage_port::port::{
    MAX_SERVICE_ACTIONS_PER_RUN, UninstallRequestInputOverrides, build_uninstall_request_input,
};
use lifecycle_port::error::LifecycleError;
use lifecycle_port::reconcile::{
    build_lifecycle_reconcile_params, build_lifecycle_reconcile_payload,
};

use crate::error::InstallCoordinatorRefusal;

use super::test_harness::{
    OwnedHostDeps, TestPortModes, build_default_cas_dispatch,
    build_default_credential_store_dispatch, build_default_firewall_dispatch, build_lifecycle_step,
    run_future,
};
use super::test_harness_ports::StubOutcomeMode;
use super::{
    ServiceAndFirewallParamsOverrides, ServiceAndFirewallPayload,
    build_service_and_firewall_params, manage_service_and_firewall,
};

fn empty_service_payload() -> ServiceAndFirewallPayload {
    ServiceAndFirewallPayload {
        lifecycle_steps: Vec::new(),
        firewall_dispatch: None,
        uninstall_request: None,
        uninstall_credential_store_dispatch: None,
        uninstall_cas_dispatch: None,
        reconcile_lapsed_lifecycle: None,
        reconcile_lapsed_credential_store: None,
        reconcile_lapsed_firewall: None,
    }
}

/// Covers: SI-06, IC-03, BRANCH-SERVICE-ACTION-LIMIT-EXCEEDED
/// Contract: manage_service_and_firewall refuses lifecycle action lists exceeding MAX_SERVICE_ACTIONS_PER_RUN ahead of executing any OS supervisor call.
/// Arrange: 17 lifecycle steps (> MAX_SERVICE_ACTIONS_PER_RUN = 16) with CleanInstall params.
/// Act: invoke manage_service_and_firewall.
/// Assert: returns Err(InstallCoordinatorError) with ValueRefusal, CheckpointSequenceViolation(ServiceRegistered, None), and zero lifecycle port calls.
#[test]
fn service_firewall_refuses_lifecycle_steps_exceeding_max_limit()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let params = build_service_and_firewall_params(Default::default());
    let mut payload = empty_service_payload();
    let over_limit = MAX_SERVICE_ACTIONS_PER_RUN.saturating_add(1);
    payload.lifecycle_steps = (0..over_limit)
        .map(|_| build_lifecycle_step(ServiceLifecycleAction::Inspect))
        .collect();

    // Act
    let result = run_future(manage_service_and_firewall(&deps, params, payload))?;

    // Assert
    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("expected action limit refusal".into()),
    };
    assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(
        err.checkpoint(),
        Some(InstallCheckpointKind::ServiceRegistered)
    );
    assert_eq!(
        err.refusal(),
        Some(&InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: InstallCheckpointKind::ServiceRegistered,
            observed_checkpoint: None,
        })
    );
    assert_eq!(owned.counters.lifecycle.load(Ordering::SeqCst), 0);
    Ok(())
} // service_firewall_refuses_lifecycle_steps_exceeding_max_limit

/// Covers: SI-18, BRANCH-UNINSTALL-REMOVAL-UNCONFIRMED
/// Contract: manage_service_and_firewall refuses StatePreservingUninstall with missing UninstallRequest or unconfirmed destructive removal policy.
/// Arrange: StatePreservingUninstall params tested with uninstall_request=None and with ExplicitRemoveAllUserState + explicit_removal_confirmed=false.
/// Act: invoke manage_service_and_firewall on both payloads.
/// Assert: missing request returns MissingRequiredInputSlot(UninstallRequest), unconfirmed destructive policy returns UninstallRemovalUnconfirmed, both ValueRefusal at ServiceRegistered.
#[test]
fn service_firewall_refuses_missing_or_unconfirmed_destructive_uninstall()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let params = build_service_and_firewall_params(ServiceAndFirewallParamsOverrides {
        operation: Some(InstallOperationKind::StatePreservingUninstall),
        ..Default::default()
    });
    let mut unconfirmed_payload = empty_service_payload();
    unconfirmed_payload.uninstall_request = Some(build_uninstall_request_input(
        UninstallRequestInputOverrides {
            preservation_policy: Some(UninstallPreservationPolicy::ExplicitRemoveAllUserState),
            explicit_removal_confirmed: Some(false),
            ..Default::default()
        },
    ));

    // Act
    let missing_res = run_future(manage_service_and_firewall(
        &deps,
        params,
        empty_service_payload(),
    ))?;
    let unconfirmed_res = run_future(manage_service_and_firewall(
        &deps,
        params,
        unconfirmed_payload,
    ))?;

    // Assert
    let missing_err = match missing_res {
        Err(err) => err,
        Ok(_) => return Err("expected MissingRequiredInputSlot(UninstallRequest)".into()),
    };
    assert_eq!(
        missing_err.disposition(),
        InstallStageDisposition::ValueRefusal
    );
    assert_eq!(
        missing_err.refusal(),
        Some(&InstallCoordinatorRefusal::Composition(Box::new(
            InstallStageCompositionRefusal::MissingRequiredInputSlot {
                operation: InstallOperationKind::StatePreservingUninstall,
                slot: InstallStageInputSlot::UninstallRequest,
            }
        )))
    );
    let unconfirmed_err = match unconfirmed_res {
        Err(err) => err,
        Ok(_) => return Err("expected UninstallRemovalUnconfirmed".into()),
    };
    assert_eq!(
        unconfirmed_err.disposition(),
        InstallStageDisposition::ValueRefusal
    );
    assert_eq!(
        unconfirmed_err.refusal(),
        Some(&InstallCoordinatorRefusal::UninstallRemovalUnconfirmed {
            policy: UninstallPreservationPolicy::ExplicitRemoveAllUserState,
        })
    );
    Ok(())
} // service_firewall_refuses_missing_or_unconfirmed_destructive_uninstall

/// Covers: SI-06, IC-03, IC-07, BRANCH-SERVICE-RECONCILE-LAPSED-ERROR, BRANCH-SERVICE-LIFECYCLE-CALL-ERROR
/// Contract: manage_service_and_firewall maps missing lifecycle, credential-store, and firewall reconcile deps to CheckpointSequenceViolation and confines LifecycleError unchanged on call_lifecycle failure.
/// Arrange: payloads requesting each lapsed reconciliation with None reconcile deps, plus a failing lifecycle port fixture.
/// Act: invoke manage_service_and_firewall for each case.
/// Assert: missing reconcile deps return CheckpointSequenceViolation(ServiceRegistered, None) and failing lifecycle downcasts to LifecycleError.
#[test]
fn service_firewall_handles_reconcile_errors_and_confines_lifecycle_error()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (ok_owned, ok_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let ok_fs_deps = ok_fs.as_deps();
    let ok_deps = ok_owned.as_deps(&ok_fs_deps);

    let (lc_owned, lc_fs) = OwnedHostDeps::new(TestPortModes {
        lifecycle: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let lc_fs_deps = lc_fs.as_deps();
    let lc_deps = lc_owned.as_deps(&lc_fs_deps);

    let params = build_service_and_firewall_params(Default::default());

    let mut lc_rec = empty_service_payload();
    lc_rec.reconcile_lapsed_lifecycle = Some((
        build_lifecycle_reconcile_params(Default::default()),
        build_lifecycle_reconcile_payload(Default::default()),
    ));
    let mut cs_rec = empty_service_payload();
    cs_rec.reconcile_lapsed_credential_store = Some((
        build_credential_store_reconcile_params(Default::default()),
        build_credential_store_reconcile_payload(Default::default()),
    ));
    let mut fw_rec = empty_service_payload();
    fw_rec.reconcile_lapsed_firewall = Some((
        build_reconcile_firewall_params(Default::default()),
        build_reconcile_firewall_payload(Default::default()),
    ));
    let mut lc_call_payload = empty_service_payload();
    lc_call_payload
        .lifecycle_steps
        .push(build_lifecycle_step(ServiceLifecycleAction::Install));

    // Act
    let lc_rec_res = run_future(manage_service_and_firewall(&ok_deps, params, lc_rec))?;
    let cs_rec_res = run_future(manage_service_and_firewall(&ok_deps, params, cs_rec))?;
    let fw_rec_res = run_future(manage_service_and_firewall(&ok_deps, params, fw_rec))?;
    let lc_call_res = run_future(manage_service_and_firewall(
        &lc_deps,
        params,
        lc_call_payload,
    ))?;

    // Assert
    for res in [lc_rec_res, cs_rec_res, fw_rec_res] {
        let err = match res {
            Err(err) => err,
            Ok(_) => return Err("expected CheckpointSequenceViolation".into()),
        };
        assert_eq!(
            err.refusal(),
            Some(&InstallCoordinatorRefusal::CheckpointSequenceViolation {
                expected_checkpoint: InstallCheckpointKind::ServiceRegistered,
                observed_checkpoint: None,
            })
        );
    }
    let lc_err = match lc_call_res {
        Err(err) => err,
        Ok(_) => return Err("expected confined LifecycleError".into()),
    };
    assert_eq!(
        lc_err.checkpoint(),
        Some(InstallCheckpointKind::ServiceRegistered)
    );
    assert!(
        lc_err
            .downcast_inner_error_ref::<LifecycleError>()
            .is_some()
    );
    Ok(())
} // service_firewall_handles_reconcile_errors_and_confines_lifecycle_error

/// Covers: SI-18, IC-07, BRANCH-UNINSTALL-TEARDOWN-AND-PRESERVATION
/// Contract: StatePreservingUninstall preserves identity/recovery and plaintext CAS by default without calling teardown ports, runs confirmed teardown dispatches when authorized, and confines CredentialStoreError and CasError unchanged.
/// Arrange: StatePreservingUninstall params across PreserveUserStateDefault, confirmed ExplicitRemoveAllUserState, and failing credential-store and CAS teardown fixtures.
/// Act: invoke manage_service_and_firewall for each uninstall scenario.
/// Assert: default uninstall skips teardown and reports (true, true); confirmed removal invokes both teardown ports and reports (false, false); teardown failures downcast to CredentialStoreError and CasError.
#[test]
fn service_firewall_enforces_uninstall_preservation_and_confirmed_teardown()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let params = build_service_and_firewall_params(ServiceAndFirewallParamsOverrides {
        operation: Some(InstallOperationKind::StatePreservingUninstall),
        ..Default::default()
    });
    let (ok_owned, ok_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let ok_fs_deps = ok_fs.as_deps();
    let ok_deps = ok_owned.as_deps(&ok_fs_deps);

    let mut preserve_payload = empty_service_payload();
    preserve_payload
        .lifecycle_steps
        .push(build_lifecycle_step(ServiceLifecycleAction::Remove));
    preserve_payload.uninstall_request = Some(build_uninstall_request_input(
        UninstallRequestInputOverrides {
            preservation_policy: Some(UninstallPreservationPolicy::PreserveUserStateDefault),
            explicit_removal_confirmed: Some(false),
            remove_owned_services: Some(false),
            ..Default::default()
        },
    ));
    preserve_payload.uninstall_credential_store_dispatch =
        Some(build_default_credential_store_dispatch());
    preserve_payload.uninstall_cas_dispatch = Some(build_default_cas_dispatch());

    let mut confirm_payload = empty_service_payload();
    confirm_payload
        .lifecycle_steps
        .push(build_lifecycle_step(ServiceLifecycleAction::Remove));
    confirm_payload.uninstall_request = Some(build_uninstall_request_input(
        UninstallRequestInputOverrides {
            preservation_policy: Some(UninstallPreservationPolicy::ExplicitRemoveAllUserState),
            explicit_removal_confirmed: Some(true),
            remove_owned_services: Some(true),
            ..Default::default()
        },
    ));
    confirm_payload.uninstall_credential_store_dispatch =
        Some(build_default_credential_store_dispatch());
    confirm_payload.uninstall_cas_dispatch = Some(build_default_cas_dispatch());

    let (cs_fail_owned, cs_fail_fs) = OwnedHostDeps::new(TestPortModes {
        credential_store: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let cs_fail_fs_deps = cs_fail_fs.as_deps();
    let cs_fail_deps = cs_fail_owned.as_deps(&cs_fail_fs_deps);

    let (cas_fail_owned, cas_fail_fs) = OwnedHostDeps::new(TestPortModes {
        cas: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let cas_fail_fs_deps = cas_fail_fs.as_deps();
    let cas_fail_deps = cas_fail_owned.as_deps(&cas_fail_fs_deps);

    // Act
    let preserve_out = run_future(manage_service_and_firewall(
        &ok_deps,
        params,
        preserve_payload,
    ))??;
    let confirm_out = run_future(manage_service_and_firewall(
        &ok_deps,
        params,
        confirm_payload,
    ))??;

    let mut cs_fail_payload = empty_service_payload();
    cs_fail_payload.uninstall_request = Some(build_uninstall_request_input(
        UninstallRequestInputOverrides {
            preservation_policy: Some(
                UninstallPreservationPolicy::ExplicitRemoveIdentityAndRecovery,
            ),
            explicit_removal_confirmed: Some(true),
            remove_owned_services: Some(false),
            ..Default::default()
        },
    ));
    cs_fail_payload.uninstall_credential_store_dispatch =
        Some(build_default_credential_store_dispatch());
    let cs_fail_res = run_future(manage_service_and_firewall(
        &cs_fail_deps,
        params,
        cs_fail_payload,
    ))?;

    let mut cas_fail_payload = empty_service_payload();
    cas_fail_payload.uninstall_request = Some(build_uninstall_request_input(
        UninstallRequestInputOverrides {
            preservation_policy: Some(UninstallPreservationPolicy::ExplicitRemovePlaintextCas),
            explicit_removal_confirmed: Some(true),
            remove_owned_services: Some(false),
            ..Default::default()
        },
    ));
    cas_fail_payload.uninstall_cas_dispatch = Some(build_default_cas_dispatch());
    let cas_fail_res = run_future(manage_service_and_firewall(
        &cas_fail_deps,
        params,
        cas_fail_payload,
    ))?;

    // Assert
    assert!(preserve_out.service_actions_applied.is_empty());
    assert!(preserve_out.identity_and_recovery_preserved);
    assert!(preserve_out.plaintext_cas_preserved);
    assert_eq!(
        confirm_out.service_actions_applied,
        vec![ServiceLifecycleAction::Remove]
    );
    assert!(!confirm_out.firewall_rule_applied);
    assert!(!confirm_out.identity_and_recovery_preserved);
    assert!(!confirm_out.plaintext_cas_preserved);
    assert_eq!(ok_owned.counters.credential_store.load(Ordering::SeqCst), 1);
    assert_eq!(ok_owned.counters.cas.load(Ordering::SeqCst), 1);

    let cs_err = match cs_fail_res {
        Err(err) => err,
        Ok(_) => return Err("expected CredentialStoreError".into()),
    };
    assert!(
        cs_err
            .downcast_inner_error_ref::<CredentialStoreError>()
            .is_some()
    );
    let cas_err = match cas_fail_res {
        Err(err) => err,
        Ok(_) => return Err("expected CasError".into()),
    };
    assert!(cas_err.downcast_inner_error_ref::<CasError>().is_some());
    Ok(())
} // service_firewall_enforces_uninstall_preservation_and_confirmed_teardown

/// Covers: SI-06, SI-16, SI-17, IC-03, BRANCH-SERVICE-FIREWALL-CONSENTED-OR-SKIPPED
/// Contract: manage_service_and_firewall skips firewall mutation when consent is false, invokes invoke_firewall when consent is true, and confines FirewallError unchanged on failure.
/// Arrange: CleanInstall params with firewall_consent_accepted=false vs true on succeeding and failing firewall fixtures.
/// Act: invoke manage_service_and_firewall for skipped, consented-success, and consented-failure cases.
/// Assert: skipped performs 0 firewall calls with firewall_rule_applied=false; consented succeeds with firewall_rule_applied=true; failing firewall downcasts to FirewallError.
#[test]
fn service_firewall_skips_unconsented_and_applies_or_confines_consented_firewall()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (ok_owned, ok_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let ok_fs_deps = ok_fs.as_deps();
    let ok_deps = ok_owned.as_deps(&ok_fs_deps);

    let (fw_fail_owned, fw_fail_fs) = OwnedHostDeps::new(TestPortModes {
        firewall: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let fw_fail_fs_deps = fw_fail_fs.as_deps();
    let fw_fail_deps = fw_fail_owned.as_deps(&fw_fail_fs_deps);

    let skipped_params = build_service_and_firewall_params(ServiceAndFirewallParamsOverrides {
        firewall_consent_accepted: Some(false),
        ..Default::default()
    });
    let consented_params = build_service_and_firewall_params(ServiceAndFirewallParamsOverrides {
        firewall_consent_accepted: Some(true),
        ..Default::default()
    });

    let make_payload = || {
        let mut p = empty_service_payload();
        p.lifecycle_steps
            .push(build_lifecycle_step(ServiceLifecycleAction::Install));
        p.lifecycle_steps
            .push(build_lifecycle_step(ServiceLifecycleAction::Start));
        p.firewall_dispatch = Some(build_default_firewall_dispatch());
        p
    };

    // Act
    let skipped_out = run_future(manage_service_and_firewall(
        &ok_deps,
        skipped_params,
        make_payload(),
    ))??;
    let consented_out = run_future(manage_service_and_firewall(
        &ok_deps,
        consented_params,
        make_payload(),
    ))??;
    let fail_res = run_future(manage_service_and_firewall(
        &fw_fail_deps,
        consented_params,
        make_payload(),
    ))?;

    // Assert
    assert!(!skipped_out.firewall_rule_applied);
    assert_eq!(
        skipped_out.service_actions_applied,
        vec![
            ServiceLifecycleAction::Install,
            ServiceLifecycleAction::Start
        ]
    );
    assert!(consented_out.firewall_rule_applied);
    assert!(consented_out.identity_and_recovery_preserved);
    assert!(consented_out.plaintext_cas_preserved);
    assert_eq!(ok_owned.counters.firewall.load(Ordering::SeqCst), 1);

    let fw_err = match fail_res {
        Err(err) => err,
        Ok(_) => return Err("expected FirewallError".into()),
    };
    assert!(fw_err.downcast_inner_error_ref::<FirewallError>().is_some());
    Ok(())
} // service_firewall_skips_unconsented_and_applies_or_confines_consented_firewall
