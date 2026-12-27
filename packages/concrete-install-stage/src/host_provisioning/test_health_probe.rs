//! Unit tests for `probe_active_end_to_end_health` covering active-probe timeout degradation, IPC/Lifecycle/CAS/PackageHost/Ingest probe failures, `CacheOnly` ingest isolation, and `Ready` active end-to-end health reports.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use cas_port::error::CasError;
use ingest_port::error::IngestError;
use install_stage_port::declaration::{
    HealthProbeBasis, InstallCheckpointKind, InstallControlSurface, InstallHealthState,
    InstallOperatingMode, InstallStageInnerFamilyKind,
};
use install_stage_port::error::InstallStageDisposition;
use ipc_port::error::IpcError;
use lifecycle_port::error::LifecycleError;
use package_host_port::error::PackageHostError;

use crate::error::InstallCoordinatorRefusal;
use crate::settings::Settings;

use super::test_harness::{OwnedHostDeps, TestPortModes, build_health_probe_payload, run_future};
use super::test_harness_ports::StubOutcomeMode;
use super::{
    ActiveHealthProbeParamsOverrides, build_active_health_probe_params,
    probe_active_end_to_end_health,
};

/// Covers: SI-13, IC-08, BRANCH-HEALTH-PROBE-TIMEOUT-DEGRADED
/// Contract: probe_active_end_to_end_health classifies exceeded active_probe_timeout_millis as Degraded, refusing with PreEffectFailure HealthNotReady when require_ready=true and returning Ok(HealthReportOutput) when require_ready=false.
/// Arrange: Settings::defaults() (15_000 ms timeout) with probe_elapsed_millis=15_001 under both require_ready=true and require_ready=false.
/// Act: invoke probe_active_end_to_end_health for both modes.
/// Assert: require_ready=true returns PreEffectFailure HealthNotReady(Degraded, DesktopTauri); require_ready=false returns Ok(HealthReportOutput) with Degraded and ActiveEndToEndProbe; zero inner ports are called.
#[test]
fn health_probe_classifies_exceeded_timeout_as_degraded() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let settings = Settings::defaults();
    let over_timeout = settings.active_probe_timeout_millis().saturating_add(1);
    let strict_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            control_surface: Some(InstallControlSurface::DesktopTauri),
            require_ready: Some(true),
            ..Default::default()
        },
    );
    let report_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            control_surface: Some(InstallControlSurface::DesktopTauri),
            require_ready: Some(false),
            ..Default::default()
        },
    );

    // Act
    let strict_res = run_future(probe_active_end_to_end_health(
        &deps,
        strict_params,
        build_health_probe_payload(over_timeout, true),
    ))?;
    let report_out = run_future(probe_active_end_to_end_health(
        &deps,
        report_params,
        build_health_probe_payload(over_timeout, true),
    ))??;

    // Assert
    let err = match strict_res {
        Err(err) => err,
        Ok(_) => return Err("expected HealthNotReady on timeout".into()),
    };
    assert_eq!(err.disposition(), InstallStageDisposition::PreEffectFailure);
    assert_eq!(
        err.checkpoint(),
        Some(InstallCheckpointKind::HealthVerified)
    );
    assert_eq!(
        err.refusal(),
        Some(&InstallCoordinatorRefusal::HealthNotReady {
            observed_state: InstallHealthState::Degraded,
            control_surface: InstallControlSurface::DesktopTauri,
        })
    );
    assert_eq!(report_out.form.health_state, InstallHealthState::Degraded);
    assert_eq!(
        report_out.form.probe_basis,
        HealthProbeBasis::ActiveEndToEndProbe
    );
    assert_eq!(
        report_out.form.control_surface,
        InstallControlSurface::DesktopTauri
    );
    assert!(report_out.probed_families.is_empty());
    assert_eq!(owned.counters.ipc.load(Ordering::SeqCst), 0);
    Ok(())
} // health_probe_classifies_exceeded_timeout_as_degraded

/// Covers: SI-13, IC-08, BRANCH-HEALTH-IPC-PROBE-FAILURE
/// Contract: probe_active_end_to_end_health classifies IPC ValueRefusal as Incompatible and non-ValueRefusal as Installed when require_ready=false, and confines IpcError unchanged when require_ready=true.
/// Arrange: IPC fixtures failing with ValueRefusal and PreEffectFailure across require_ready=false and require_ready=true.
/// Act: invoke probe_active_end_to_end_health for all three combinations.
/// Assert: ValueRefusal reports Incompatible, PreEffectFailure reports Installed, both record {Ipc} in probed_families, and require_ready=true downcasts to IpcError.
#[test]
fn health_probe_handles_ipc_probe_failures() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let settings = Settings::defaults();
    let report_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            require_ready: Some(false),
            ..Default::default()
        },
    );
    let strict_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            require_ready: Some(true),
            ..Default::default()
        },
    );

    let (val_owned, val_fs) = OwnedHostDeps::new(TestPortModes {
        ipc: StubOutcomeMode::FailValueRefusal,
        ..TestPortModes::all_succeed()
    });
    let val_fs_deps = val_fs.as_deps();
    let val_deps = val_owned.as_deps(&val_fs_deps);

    let (pre_owned, pre_fs) = OwnedHostDeps::new(TestPortModes {
        ipc: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let pre_fs_deps = pre_fs.as_deps();
    let pre_deps = pre_owned.as_deps(&pre_fs_deps);

    // Act
    let incompat_report = run_future(probe_active_end_to_end_health(
        &val_deps,
        report_params,
        build_health_probe_payload(50, false),
    ))??;
    let installed_report = run_future(probe_active_end_to_end_health(
        &pre_deps,
        report_params,
        build_health_probe_payload(50, false),
    ))??;
    let strict_res = run_future(probe_active_end_to_end_health(
        &pre_deps,
        strict_params,
        build_health_probe_payload(50, false),
    ))?;

    // Assert
    let expected_families = BTreeSet::from([InstallStageInnerFamilyKind::Ipc]);
    assert_eq!(
        incompat_report.form.health_state,
        InstallHealthState::Incompatible
    );
    assert_eq!(incompat_report.probed_families, expected_families);
    assert_eq!(
        installed_report.form.health_state,
        InstallHealthState::Installed
    );
    assert_eq!(installed_report.probed_families, expected_families);
    let err = match strict_res {
        Err(err) => err,
        Ok(_) => return Err("expected confined IpcError".into()),
    };
    assert!(err.downcast_inner_error_ref::<IpcError>().is_some());
    assert_eq!(
        err.checkpoint(),
        Some(InstallCheckpointKind::HealthVerified)
    );
    Ok(())
} // health_probe_handles_ipc_probe_failures

/// Covers: SI-13, IC-08, BRANCH-HEALTH-LIFECYCLE-CAS-PACKAGE-HOST-PROBE-FAILURE
/// Contract: probe_active_end_to_end_health classifies Lifecycle non-ValueRefusal as Configured, CAS and PackageHost non-ValueRefusal as Degraded, ValueRefusal on any of them as Incompatible, and confines each inner error when require_ready=true.
/// Arrange: fixtures failing Lifecycle (PreEffect and ValueRefusal), CAS (PreEffect), and PackageHost (PreEffect) across require_ready=false and require_ready=true.
/// Act: invoke probe_active_end_to_end_health for each failing stage.
/// Assert: non-strict calls emit Configured/Incompatible/Degraded with exact probed_families prefixes, and strict calls downcast to LifecycleError, CasError, and PackageHostError.
#[test]
fn health_probe_handles_lifecycle_cas_and_package_host_failures()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let settings = Settings::defaults();
    let report_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            require_ready: Some(false),
            ..Default::default()
        },
    );
    let strict_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            require_ready: Some(true),
            ..Default::default()
        },
    );

    let (lc_pre_owned, lc_pre_fs) = OwnedHostDeps::new(TestPortModes {
        lifecycle: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let lc_pre_fs_deps = lc_pre_fs.as_deps();
    let lc_pre_deps = lc_pre_owned.as_deps(&lc_pre_fs_deps);

    let (lc_val_owned, lc_val_fs) = OwnedHostDeps::new(TestPortModes {
        lifecycle: StubOutcomeMode::FailValueRefusal,
        ..TestPortModes::all_succeed()
    });
    let lc_val_fs_deps = lc_val_fs.as_deps();
    let lc_val_deps = lc_val_owned.as_deps(&lc_val_fs_deps);

    let (cas_owned, cas_fs) = OwnedHostDeps::new(TestPortModes {
        cas: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let cas_fs_deps = cas_fs.as_deps();
    let cas_deps = cas_owned.as_deps(&cas_fs_deps);

    let (ph_owned, ph_fs) = OwnedHostDeps::new(TestPortModes {
        package_host: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let ph_fs_deps = ph_fs.as_deps();
    let ph_deps = ph_owned.as_deps(&ph_fs_deps);

    // Act
    let lc_cfg = run_future(probe_active_end_to_end_health(
        &lc_pre_deps,
        report_params,
        build_health_probe_payload(50, false),
    ))??;
    let lc_incompat = run_future(probe_active_end_to_end_health(
        &lc_val_deps,
        report_params,
        build_health_probe_payload(50, false),
    ))??;
    let lc_strict = run_future(probe_active_end_to_end_health(
        &lc_pre_deps,
        strict_params,
        build_health_probe_payload(50, false),
    ))?;
    let cas_deg = run_future(probe_active_end_to_end_health(
        &cas_deps,
        report_params,
        build_health_probe_payload(50, false),
    ))??;
    let cas_strict = run_future(probe_active_end_to_end_health(
        &cas_deps,
        strict_params,
        build_health_probe_payload(50, false),
    ))?;
    let ph_deg = run_future(probe_active_end_to_end_health(
        &ph_deps,
        report_params,
        build_health_probe_payload(50, false),
    ))??;
    let ph_strict = run_future(probe_active_end_to_end_health(
        &ph_deps,
        strict_params,
        build_health_probe_payload(50, false),
    ))?;

    // Assert
    assert_eq!(lc_cfg.form.health_state, InstallHealthState::Configured);
    assert_eq!(
        lc_cfg.probed_families,
        BTreeSet::from([
            InstallStageInnerFamilyKind::Ipc,
            InstallStageInnerFamilyKind::Lifecycle,
        ])
    );
    assert_eq!(
        lc_incompat.form.health_state,
        InstallHealthState::Incompatible
    );
    let lc_err = match lc_strict {
        Err(err) => err,
        Ok(_) => return Err("expected LifecycleError".into()),
    };
    assert!(
        lc_err
            .downcast_inner_error_ref::<LifecycleError>()
            .is_some()
    );

    assert_eq!(cas_deg.form.health_state, InstallHealthState::Degraded);
    assert_eq!(
        cas_deg.probed_families,
        BTreeSet::from([
            InstallStageInnerFamilyKind::Ipc,
            InstallStageInnerFamilyKind::Lifecycle,
            InstallStageInnerFamilyKind::Cas,
        ])
    );
    let cas_err = match cas_strict {
        Err(err) => err,
        Ok(_) => return Err("expected CasError".into()),
    };
    assert!(cas_err.downcast_inner_error_ref::<CasError>().is_some());

    assert_eq!(ph_deg.form.health_state, InstallHealthState::Degraded);
    assert_eq!(
        ph_deg.probed_families,
        BTreeSet::from([
            InstallStageInnerFamilyKind::Ipc,
            InstallStageInnerFamilyKind::Lifecycle,
            InstallStageInnerFamilyKind::Cas,
            InstallStageInnerFamilyKind::PackageHost,
        ])
    );
    let ph_err = match ph_strict {
        Err(err) => err,
        Ok(_) => return Err("expected PackageHostError".into()),
    };
    assert!(
        ph_err
            .downcast_inner_error_ref::<PackageHostError>()
            .is_some()
    );
    Ok(())
} // health_probe_handles_lifecycle_cas_and_package_host_failures

/// Covers: SI-13, IC-08, BRANCH-HEALTH-INGEST-PROBE-NETWORKED-FAILURE, BRANCH-HEALTH-ACTIVE-READY-SUCCESS
/// Contract: probe_active_end_to_end_health probes ingest only in FullNetworked mode (confining IngestError or reporting Degraded/Incompatible), never invokes call_ingest in CacheOnly mode, and returns Ready when all active probes pass.
/// Arrange: failing-ingest fixtures (PreEffect and ValueRefusal) and an all-succeeding fixture across FullNetworked and CacheOnly modes.
/// Act: invoke probe_active_end_to_end_health for FullNetworked failures, CacheOnly with failing-ingest stub, and FullNetworked Ready success.
/// Assert: FullNetworked classifies Ingest failures and confines IngestError; CacheOnly succeeds with Ready and 0 ingest calls; FullNetworked success returns Ready with all 5 probed families and admits_protected_operations() == true.
#[test]
fn health_probe_enforces_networked_ingest_and_emits_ready_report()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let settings = Settings::defaults();
    let (ing_pre_owned, ing_pre_fs) = OwnedHostDeps::new(TestPortModes {
        ingest: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    });
    let ing_pre_fs_deps = ing_pre_fs.as_deps();
    let ing_pre_deps = ing_pre_owned.as_deps(&ing_pre_fs_deps);

    let (ing_val_owned, ing_val_fs) = OwnedHostDeps::new(TestPortModes {
        ingest: StubOutcomeMode::FailValueRefusal,
        ..TestPortModes::all_succeed()
    });
    let ing_val_fs_deps = ing_val_fs.as_deps();
    let ing_val_deps = ing_val_owned.as_deps(&ing_val_fs_deps);

    let (ok_owned, ok_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let ok_fs_deps = ok_fs.as_deps();
    let ok_deps = ok_owned.as_deps(&ok_fs_deps);

    let net_report_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            operating_mode: Some(InstallOperatingMode::FullNetworked),
            require_ready: Some(false),
            ..Default::default()
        },
    );
    let net_strict_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            operating_mode: Some(InstallOperatingMode::FullNetworked),
            control_surface: Some(InstallControlSurface::VsCodeExtension),
            require_ready: Some(true),
            ..Default::default()
        },
    );
    let cache_only_params = build_active_health_probe_params(
        &settings,
        ActiveHealthProbeParamsOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            require_ready: Some(true),
            ..Default::default()
        },
    );

    // Act
    let ing_deg = run_future(probe_active_end_to_end_health(
        &ing_pre_deps,
        net_report_params,
        build_health_probe_payload(50, true),
    ))??;
    let ing_incompat = run_future(probe_active_end_to_end_health(
        &ing_val_deps,
        net_report_params,
        build_health_probe_payload(50, true),
    ))??;
    let ing_strict = run_future(probe_active_end_to_end_health(
        &ing_pre_deps,
        net_strict_params,
        build_health_probe_payload(50, true),
    ))?;
    let cache_only_ready = run_future(probe_active_end_to_end_health(
        &ing_pre_deps,
        cache_only_params,
        build_health_probe_payload(50, true),
    ))??;
    let full_ready = run_future(probe_active_end_to_end_health(
        &ok_deps,
        net_strict_params,
        build_health_probe_payload(42, true),
    ))??;

    // Assert
    assert_eq!(ing_deg.form.health_state, InstallHealthState::Degraded);
    assert!(
        ing_deg
            .probed_families
            .contains(&InstallStageInnerFamilyKind::Ingest)
    );
    assert_eq!(
        ing_incompat.form.health_state,
        InstallHealthState::Incompatible
    );
    let ing_err = match ing_strict {
        Err(err) => err,
        Ok(_) => return Err("expected confined IngestError".into()),
    };
    assert!(ing_err.downcast_inner_error_ref::<IngestError>().is_some());

    assert_eq!(
        cache_only_ready.form.health_state,
        InstallHealthState::Ready
    );
    assert!(
        !cache_only_ready
            .probed_families
            .contains(&InstallStageInnerFamilyKind::Ingest)
    );
    assert!(full_ready.form.health_state.admits_protected_operations());
    assert_eq!(
        full_ready.form.probe_basis,
        HealthProbeBasis::ActiveEndToEndProbe
    );
    assert_eq!(
        full_ready.form.control_surface,
        InstallControlSurface::VsCodeExtension
    );
    assert_eq!(full_ready.probe_elapsed_millis, 42);
    assert_eq!(
        full_ready.probed_families,
        BTreeSet::from([
            InstallStageInnerFamilyKind::Ipc,
            InstallStageInnerFamilyKind::Lifecycle,
            InstallStageInnerFamilyKind::Cas,
            InstallStageInnerFamilyKind::PackageHost,
            InstallStageInnerFamilyKind::Ingest,
        ])
    );
    assert_eq!(ok_owned.counters.package_host.load(Ordering::SeqCst), 1);
    assert_eq!(ok_owned.counters.ingest.load(Ordering::SeqCst), 1);
    Ok(())
} // health_probe_enforces_networked_ingest_and_emits_ready_report
