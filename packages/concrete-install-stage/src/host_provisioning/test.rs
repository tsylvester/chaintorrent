//! Unit tests for `HostProvisioningDeps` formatting, `mock` builders, `unprivileged_service_facility_for_os`, and platform service-facility selection in `verify_platform_and_artifact`.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind,
    PlatformTargetFormDescriptorConstructorParamsOverrides, ServiceFacilityKind,
    TargetOperatingSystem, build_platform_target_form_descriptor,
};
use install_stage_port::error::InstallStageDisposition;
use install_stage_port::port::{PlatformContextInputOverrides, build_platform_context_input};

use crate::declaration::CoordinatorDeclarationError;
use crate::error::InstallCoordinatorRefusal;
use crate::settings::{
    ServiceElevationPolicy, Settings, SettingsConstructorParamsOverrides, build_settings,
};

use super::test_harness::{OwnedHostDeps, TestPortModes, run_future};
use super::{
    ActiveHealthProbeParams, ActiveHealthProbeParamsOverrides, PlatformArtifactVerificationOutcome,
    PlatformArtifactVerificationOutcomeOverrides, PlatformArtifactVerificationParams,
    PlatformArtifactVerificationParamsOverrides, PlatformArtifactVerificationPayload,
    RedirectProvisioningParams, RedirectProvisioningParamsOverrides, ServiceAndFirewallOutcome,
    ServiceAndFirewallOutcomeOverrides, ServiceAndFirewallParams,
    ServiceAndFirewallParamsOverrides, StoreRootProvisioningParams,
    StoreRootProvisioningParamsOverrides, build_active_health_probe_params,
    build_platform_artifact_verification_outcome, build_platform_artifact_verification_params,
    build_redirect_provisioning_params, build_service_and_firewall_outcome,
    build_service_and_firewall_params, build_store_root_provisioning_params,
    unprivileged_service_facility_for_os, verify_platform_and_artifact,
};

/// Covers: SI-03, SI-06, IC-03, BRANCH-UNPRIVILEGED-FACILITY-PER-OS
/// Contract: unprivileged_service_facility_for_os maps Linux, MacOs, and Windows exhaustively to their persistent unprivileged user service facilities.
/// Arrange: all three TargetOperatingSystem variants.
/// Act: invoke unprivileged_service_facility_for_os on Linux, MacOs, and Windows.
/// Assert: Linux maps to SystemdUser, MacOs to LaunchdUserAgent, and Windows to WindowsScheduledTask, and none require elevation.
#[test]
fn unprivileged_service_facility_maps_each_os() {
    // Arrange
    let operating_systems = [
        TargetOperatingSystem::Linux,
        TargetOperatingSystem::MacOs,
        TargetOperatingSystem::Windows,
    ];

    // Act
    let facilities = [
        unprivileged_service_facility_for_os(operating_systems[0]),
        unprivileged_service_facility_for_os(operating_systems[1]),
        unprivileged_service_facility_for_os(operating_systems[2]),
    ];

    // Assert
    assert_eq!(
        facilities,
        [
            ServiceFacilityKind::SystemdUser,
            ServiceFacilityKind::LaunchdUserAgent,
            ServiceFacilityKind::WindowsScheduledTask,
        ]
    );
    assert!(facilities.iter().all(|f| !f.requires_elevation()));
} // unprivileged_service_facility_maps_each_os

/// Covers: SI-03, SI-06, SI-13, IC-03, IC-08
/// Contract: HostProvisioningDeps Debug renders non-secret presence metadata without requiring Debug on inner trait objects, and test-support builders construct valid defaults.
/// Arrange: OwnedHostDeps with all-succeeding stubs and default Settings.
/// Act: format HostProvisioningDeps via Debug and construct all seven mock builder outputs.
/// Assert: Debug output names HostProvisioningDeps and reconcile presence flags, and all builder defaults match documented baselines.
#[test]
fn host_provisioning_deps_debug_and_builders_are_valid() {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let settings = Settings::defaults();

    // Act
    let debug_text = format!("{deps:?}");
    let pa_params: PlatformArtifactVerificationParams<'_> =
        build_platform_artifact_verification_params(
            &settings,
            PlatformArtifactVerificationParamsOverrides::default(),
        );
    let pa_outcome: PlatformArtifactVerificationOutcome =
        build_platform_artifact_verification_outcome(
            PlatformArtifactVerificationOutcomeOverrides::default(),
        );
    let sr_params: StoreRootProvisioningParams =
        build_store_root_provisioning_params(StoreRootProvisioningParamsOverrides::default());
    let sf_params: ServiceAndFirewallParams =
        build_service_and_firewall_params(ServiceAndFirewallParamsOverrides::default());
    let sf_outcome: ServiceAndFirewallOutcome =
        build_service_and_firewall_outcome(ServiceAndFirewallOutcomeOverrides::default());
    let red_params: RedirectProvisioningParams =
        build_redirect_provisioning_params(RedirectProvisioningParamsOverrides::default());
    let hp_params: ActiveHealthProbeParams<'_> =
        build_active_health_probe_params(&settings, ActiveHealthProbeParamsOverrides::default());

    // Assert
    assert!(debug_text.contains("HostProvisioningDeps"));
    assert!(debug_text.contains("filesystem_reconcile: false"));
    assert_eq!(pa_params.operation, InstallOperationKind::CleanInstall);
    assert_eq!(
        pa_outcome.effective_service_facility,
        ServiceFacilityKind::SystemdUser
    );
    assert_eq!(
        sr_params.effective_service_facility,
        ServiceFacilityKind::SystemdUser
    );
    assert!(!sf_params.firewall_consent_accepted);
    assert!(sf_outcome.identity_and_recovery_preserved);
    assert!(sf_outcome.plaintext_cas_preserved);
    assert_eq!(red_params.operation, InstallOperationKind::CleanInstall);
    assert!(hp_params.require_ready);
} // host_provisioning_deps_debug_and_builders_are_valid

/// Covers: SI-03, SI-06, IC-03, BRANCH-PLATFORM-FACILITY-DISALLOWED-BY-POLICY
/// Contract: verify_platform_and_artifact refuses elevated system service requests when Settings enforces RequireUserServiceOnly.
/// Arrange: RequireUserServiceOnly Settings and a Linux SystemdSystem platform descriptor.
/// Act: invoke verify_platform_and_artifact.
/// Assert: returns Err(InstallCoordinatorError) with ValueRefusal, ServiceFacilityDisallowedByPolicy, and PlatformDetected checkpoint without calling artifact verifier.
#[test]
fn verify_platform_refuses_elevated_facility_under_user_only_policy()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let settings = build_settings(SettingsConstructorParamsOverrides {
        service_elevation_policy: Some(ServiceElevationPolicy::RequireUserServiceOnly),
        ..Default::default()
    });
    let platform = build_platform_target_form_descriptor(
        PlatformTargetFormDescriptorConstructorParamsOverrides {
            service_facility: Some(ServiceFacilityKind::SystemdSystem),
            ..Default::default()
        },
    );
    let params = build_platform_artifact_verification_params(
        &settings,
        PlatformArtifactVerificationParamsOverrides {
            platform: Some(platform),
            ..Default::default()
        },
    );
    let payload = PlatformArtifactVerificationPayload {
        platform_context: build_platform_context_input(PlatformContextInputOverrides {
            form: Some(platform),
            detected_service_facilities: Some(BTreeSet::from([
                ServiceFacilityKind::SystemdSystem,
                ServiceFacilityKind::SystemdUser,
            ])),
            elevation_available: Some(true),
            ..Default::default()
        }),
        artifact_bundle: None,
        installed_release_sequence_floor: None,
        update_schema_transition: None,
        verifier_dispatch: None,
    };

    // Act
    let result = run_future(verify_platform_and_artifact(&deps, params, payload))?;

    // Assert
    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("expected ServiceFacilityDisallowedByPolicy".into()),
    };
    assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(
        err.checkpoint(),
        Some(InstallCheckpointKind::PlatformDetected)
    );
    assert_eq!(
        err.refusal(),
        Some(&InstallCoordinatorRefusal::Declaration(Box::new(
            CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy {
                facility: ServiceFacilityKind::SystemdSystem,
                policy: ServiceElevationPolicy::RequireUserServiceOnly,
            }
        )))
    );
    assert_eq!(owned.counters.artifact_verifier.load(Ordering::SeqCst), 0);
    Ok(())
} // verify_platform_refuses_elevated_facility_under_user_only_policy

/// Covers: SI-03, SI-06, IC-03, BRANCH-PLATFORM-FACILITY-UNAVAILABLE-WITHOUT-FALLBACK
/// Contract: verify_platform_and_artifact fails closed when the requested facility is unavailable or lacks elevation and no admitted fallback exists.
/// Arrange: PreferElevatedSystemService Settings requesting SystemdSystem with elevation_available=false (so PreferUserServiceFallback does not apply).
/// Act: invoke verify_platform_and_artifact.
/// Assert: returns Err(InstallCoordinatorError) with ValueRefusal, ServiceFacilityDisallowedByPolicy, and PlatformDetected checkpoint.
#[test]
fn verify_platform_fails_closed_when_facility_unavailable_without_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let settings = build_settings(SettingsConstructorParamsOverrides {
        service_elevation_policy: Some(ServiceElevationPolicy::PreferElevatedSystemService),
        ..Default::default()
    });
    let platform = build_platform_target_form_descriptor(
        PlatformTargetFormDescriptorConstructorParamsOverrides {
            service_facility: Some(ServiceFacilityKind::SystemdSystem),
            ..Default::default()
        },
    );
    let params = build_platform_artifact_verification_params(
        &settings,
        PlatformArtifactVerificationParamsOverrides {
            platform: Some(platform),
            ..Default::default()
        },
    );
    let payload = PlatformArtifactVerificationPayload {
        platform_context: build_platform_context_input(PlatformContextInputOverrides {
            form: Some(platform),
            detected_service_facilities: Some(BTreeSet::from([
                ServiceFacilityKind::SystemdSystem,
                ServiceFacilityKind::SystemdUser,
            ])),
            elevation_available: Some(false),
            ..Default::default()
        }),
        artifact_bundle: None,
        installed_release_sequence_floor: None,
        update_schema_transition: None,
        verifier_dispatch: None,
    };

    // Act
    let result = run_future(verify_platform_and_artifact(&deps, params, payload))?;

    // Assert
    let err = match result {
        Err(err) => err,
        Ok(_) => return Err("expected unavailable facility refusal".into()),
    };
    assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(
        err.checkpoint(),
        Some(InstallCheckpointKind::PlatformDetected)
    );
    assert_eq!(
        err.refusal(),
        Some(&InstallCoordinatorRefusal::Declaration(Box::new(
            CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy {
                facility: ServiceFacilityKind::SystemdSystem,
                policy: ServiceElevationPolicy::PreferElevatedSystemService,
            }
        )))
    );
    Ok(())
} // verify_platform_fails_closed_when_facility_unavailable_without_fallback

/// Covers: SI-03, SI-06, SI-14, SI-16, SI-18, IC-03, BRANCH-PLATFORM-USER-SERVICE-FALLBACK, BRANCH-ARTIFACT-ABSENT-NO-VERIFICATION
/// Contract: verify_platform_and_artifact falls back to the OS unprivileged user facility under PreferUserServiceFallback when elevation is unavailable, and skips artifact verification when artifact_bundle is None.
/// Arrange: PreferUserServiceFallback Settings, SystemdSystem request with elevation_available=false and SystemdUser detected, and artifact_bundle=None.
/// Act: invoke verify_platform_and_artifact.
/// Assert: returns Ok with effective_service_facility == SystemdUser, None artifact root and verifier output, and zero verifier calls.
#[test]
fn verify_platform_falls_back_to_user_service_and_skips_absent_artifact()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let settings = Settings::defaults();
    let platform = build_platform_target_form_descriptor(
        PlatformTargetFormDescriptorConstructorParamsOverrides {
            service_facility: Some(ServiceFacilityKind::SystemdSystem),
            ..Default::default()
        },
    );
    let params = build_platform_artifact_verification_params(
        &settings,
        PlatformArtifactVerificationParamsOverrides {
            operation: Some(InstallOperationKind::StoreRootMigration),
            platform: Some(platform),
        },
    );
    let payload = PlatformArtifactVerificationPayload {
        platform_context: build_platform_context_input(PlatformContextInputOverrides {
            form: Some(platform),
            detected_service_facilities: Some(BTreeSet::from([ServiceFacilityKind::SystemdUser])),
            elevation_available: Some(false),
            ..Default::default()
        }),
        artifact_bundle: None,
        installed_release_sequence_floor: None,
        update_schema_transition: None,
        verifier_dispatch: None,
    };

    // Act
    let outcome = run_future(verify_platform_and_artifact(&deps, params, payload))??;

    // Assert
    assert_eq!(
        outcome.effective_service_facility,
        ServiceFacilityKind::SystemdUser
    );
    assert!(outcome.authenticated_artifact_root.is_none());
    assert!(outcome.verifier_output.is_none());
    assert_eq!(owned.counters.artifact_verifier.load(Ordering::SeqCst), 0);
    Ok(())
} // verify_platform_falls_back_to_user_service_and_skips_absent_artifact
