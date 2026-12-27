//! Unit tests for signed-artifact ceiling, platform/verifier alignment, anti-downgrade sequence rules, verifier port confinement, and success in `verify_platform_and_artifact`.

use std::sync::atomic::Ordering;

use artifact_verifier_port::error::ArtifactVerifierError;
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    ArtifactSignatureScheme, InstallCheckpointKind, InstallOperationKind, InstallStageInputSlot,
    ServiceFacilityKind, TargetCpuArchitecture, TargetOperatingSystem, UpdateSchemaTransitionKind,
};
use install_stage_port::error::InstallStageDisposition;
use install_stage_port::port::{
    ArtifactBundleInputOverrides, build_artifact_bundle_input, build_platform_context_input,
};

use crate::error::InstallCoordinatorRefusal;
use crate::settings::{Settings, SettingsConstructorParamsOverrides, build_settings};

use super::test_harness::{OwnedHostDeps, TestPortModes, build_verifier_dispatch, run_future};
use super::test_harness_ports::StubOutcomeMode;
use super::{
    PlatformArtifactVerificationParamsOverrides, PlatformArtifactVerificationPayload,
    build_platform_artifact_verification_params, verify_platform_and_artifact,
};

/// Covers: SI-03, SI-04, IC-02, BRANCH-PLATFORM-DIRECT-FACILITY-SELECTED, BRANCH-ARTIFACT-CEILING-EXCEEDED, BRANCH-ARTIFACT-PLATFORM-OR-VERIFIER-MISMATCH
/// Contract: verify_platform_and_artifact refuses zero-byte/over-ceiling artifacts, OS/arch mismatches, and verifier mismatches ahead of call_artifact_verifier.
/// Arrange: Settings with 1024-byte ceiling and Linux/X86_64/SystemdUser/Sigstore platform, paired with over-ceiling, wrong-arch, and wrong-verifier ArtifactBundleInput values.
/// Act: invoke verify_platform_and_artifact for each invalid artifact case.
/// Assert: each case returns ValueRefusal at ArtifactsAuthenticated with the exact refusal variant and zero artifact verifier calls.
#[test]
fn verify_artifact_refuses_ceiling_platform_and_verifier_mismatches()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let settings = build_settings(SettingsConstructorParamsOverrides {
        max_install_artifact_bytes: Some(1_024_u64),
        ..Default::default()
    });
    let params = build_platform_artifact_verification_params(
        &settings,
        PlatformArtifactVerificationParamsOverrides::default(),
    );
    let make_payload = |bundle| PlatformArtifactVerificationPayload {
        platform_context: build_platform_context_input(Default::default()),
        artifact_bundle: Some(bundle),
        installed_release_sequence_floor: None,
        update_schema_transition: None,
        verifier_dispatch: Some(build_verifier_dispatch()),
    };

    // Act
    let over_ceiling = run_future(verify_platform_and_artifact(
        &deps,
        params,
        make_payload(build_artifact_bundle_input(ArtifactBundleInputOverrides {
            artifact_byte_length: Some(2_048_u64),
            ..Default::default()
        })),
    ))?;
    let bad_arch = run_future(verify_platform_and_artifact(
        &deps,
        params,
        make_payload(build_artifact_bundle_input(ArtifactBundleInputOverrides {
            artifact_byte_length: Some(512_u64),
            architecture: Some(TargetCpuArchitecture::Aarch64),
            ..Default::default()
        })),
    ))?;
    let bad_verifier = run_future(verify_platform_and_artifact(
        &deps,
        params,
        make_payload(build_artifact_bundle_input(ArtifactBundleInputOverrides {
            artifact_byte_length: Some(512_u64),
            artifact_verifier: Some(ArtifactSignatureScheme::Authenticode),
            ..Default::default()
        })),
    ))?;

    // Assert
    let over_err = match over_ceiling {
        Err(err) => err,
        Ok(_) => return Err("expected ArtifactCeilingExceeded".into()),
    };
    assert_eq!(
        over_err.checkpoint(),
        Some(InstallCheckpointKind::ArtifactsAuthenticated)
    );
    assert_eq!(
        over_err.refusal(),
        Some(&InstallCoordinatorRefusal::ArtifactCeilingExceeded {
            actual_bytes: 2_048_u64,
            max_bytes: 1_024_u64,
        })
    );
    let arch_err = match bad_arch {
        Err(err) => err,
        Ok(_) => return Err("expected ArtifactPlatformMismatch".into()),
    };
    assert_eq!(
        arch_err.refusal(),
        Some(&InstallCoordinatorRefusal::Composition(Box::new(
            InstallStageCompositionRefusal::ArtifactPlatformMismatch {
                expected_operating_system: TargetOperatingSystem::Linux,
                actual_operating_system: TargetOperatingSystem::Linux,
                expected_architecture: TargetCpuArchitecture::X86_64,
                actual_architecture: TargetCpuArchitecture::Aarch64,
            }
        )))
    );
    let ver_err = match bad_verifier {
        Err(err) => err,
        Ok(_) => return Err("expected ArtifactVerifierMismatch".into()),
    };
    assert_eq!(
        ver_err.refusal(),
        Some(&InstallCoordinatorRefusal::Composition(Box::new(
            InstallStageCompositionRefusal::ArtifactVerifierMismatch {
                expected_verifier: ArtifactSignatureScheme::Sigstore,
                actual_verifier: ArtifactSignatureScheme::Authenticode,
            }
        )))
    );
    assert_eq!(owned.counters.artifact_verifier.load(Ordering::SeqCst), 0);
    Ok(())
} // verify_artifact_refuses_ceiling_platform_and_verifier_mismatches

/// Covers: SI-04, SI-17, IC-02, BRANCH-ARTIFACT-RELEASE-SEQUENCE-OR-DISPATCH-INVALID
/// Contract: verify_platform_and_artifact refuses zero release sequence, disallowed downgrades, non-advancing ForwardAdditiveMigration, non-decreasing RollbackPreviousVersion, and missing verifier_dispatch.
/// Arrange: valid platform and settings tested against sequence=0, ForwardAdditiveMigration with seq==floor, RollbackPreviousVersion with seq==floor, and verifier_dispatch=None.
/// Act: invoke verify_platform_and_artifact for each invalid sequence or dispatch case.
/// Assert: every case returns ValueRefusal with MissingRequiredInputSlot(ArtifactBundle) at ArtifactsAuthenticated and zero verifier calls.
#[test]
fn verify_artifact_refuses_invalid_release_sequence_and_missing_dispatch()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let (owned, fs_fixture) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let fs_deps = fs_fixture.as_deps();
    let deps = owned.as_deps(&fs_deps);
    let settings = Settings::defaults();
    let update_params = build_platform_artifact_verification_params(
        &settings,
        PlatformArtifactVerificationParamsOverrides {
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            ..Default::default()
        },
    );

    // Act
    let zero_seq = run_future(verify_platform_and_artifact(
        &deps,
        update_params,
        PlatformArtifactVerificationPayload {
            platform_context: build_platform_context_input(Default::default()),
            artifact_bundle: Some(build_artifact_bundle_input(ArtifactBundleInputOverrides {
                release_sequence: Some(0_u64),
                ..Default::default()
            })),
            installed_release_sequence_floor: None,
            update_schema_transition: None,
            verifier_dispatch: Some(build_verifier_dispatch()),
        },
    ))?;
    let bad_forward = run_future(verify_platform_and_artifact(
        &deps,
        update_params,
        PlatformArtifactVerificationPayload {
            platform_context: build_platform_context_input(Default::default()),
            artifact_bundle: Some(build_artifact_bundle_input(ArtifactBundleInputOverrides {
                release_sequence: Some(5_u64),
                ..Default::default()
            })),
            installed_release_sequence_floor: Some(5_u64),
            update_schema_transition: Some(UpdateSchemaTransitionKind::ForwardAdditiveMigration),
            verifier_dispatch: Some(build_verifier_dispatch()),
        },
    ))?;
    let bad_rollback = run_future(verify_platform_and_artifact(
        &deps,
        update_params,
        PlatformArtifactVerificationPayload {
            platform_context: build_platform_context_input(Default::default()),
            artifact_bundle: Some(build_artifact_bundle_input(ArtifactBundleInputOverrides {
                release_sequence: Some(5_u64),
                ..Default::default()
            })),
            installed_release_sequence_floor: Some(5_u64),
            update_schema_transition: Some(UpdateSchemaTransitionKind::RollbackPreviousVersion),
            verifier_dispatch: Some(build_verifier_dispatch()),
        },
    ))?;
    let missing_dispatch = run_future(verify_platform_and_artifact(
        &deps,
        update_params,
        PlatformArtifactVerificationPayload {
            platform_context: build_platform_context_input(Default::default()),
            artifact_bundle: Some(build_artifact_bundle_input(ArtifactBundleInputOverrides {
                release_sequence: Some(6_u64),
                ..Default::default()
            })),
            installed_release_sequence_floor: Some(5_u64),
            update_schema_transition: Some(UpdateSchemaTransitionKind::ForwardAdditiveMigration),
            verifier_dispatch: None,
        },
    ))?;

    // Assert
    let expected = InstallCoordinatorRefusal::Composition(Box::new(
        InstallStageCompositionRefusal::MissingRequiredInputSlot {
            operation: InstallOperationKind::SignedAtomicUpdate,
            slot: InstallStageInputSlot::ArtifactBundle,
        },
    ));
    for res in [zero_seq, bad_forward, bad_rollback, missing_dispatch] {
        let err = match res {
            Err(err) => err,
            Ok(_) => return Err("expected MissingRequiredInputSlot refusal".into()),
        };
        assert_eq!(err.disposition(), InstallStageDisposition::ValueRefusal);
        assert_eq!(
            err.checkpoint(),
            Some(InstallCheckpointKind::ArtifactsAuthenticated)
        );
        assert_eq!(err.refusal(), Some(&expected));
    }
    assert_eq!(owned.counters.artifact_verifier.load(Ordering::SeqCst), 0);
    Ok(())
} // verify_artifact_refuses_invalid_release_sequence_and_missing_dispatch

/// Covers: SI-03, SI-04, SI-17, IC-02, BRANCH-ARTIFACT-VERIFIER-PORT-ERROR, BRANCH-ARTIFACT-VERIFIED-SUCCESS
/// Contract: verify_platform_and_artifact confines ArtifactVerifierError unchanged on port failure and returns authenticated_artifact_root and verifier_output on success.
/// Arrange: one deps fixture with failing artifact verifier and one with succeeding artifact verifier.
/// Act: invoke verify_platform_and_artifact on both fixtures with a valid ArtifactBundleInput and verifier_dispatch.
/// Assert: failure downcasts to ArtifactVerifierError at ArtifactsAuthenticated, and success returns effective_service_facility, Some(artifact_root), and Some(verifier_output).
#[test]
fn verify_artifact_confines_port_error_and_returns_verified_outcome_on_success()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let fail_modes = TestPortModes {
        artifact_verifier: StubOutcomeMode::FailPreEffect,
        ..TestPortModes::all_succeed()
    };
    let (fail_owned, fail_fs) = OwnedHostDeps::new(fail_modes);
    let fail_fs_deps = fail_fs.as_deps();
    let fail_deps = fail_owned.as_deps(&fail_fs_deps);

    let (ok_owned, ok_fs) = OwnedHostDeps::new(TestPortModes::all_succeed());
    let ok_fs_deps = ok_fs.as_deps();
    let ok_deps = ok_owned.as_deps(&ok_fs_deps);

    let settings = Settings::defaults();
    let params = build_platform_artifact_verification_params(
        &settings,
        PlatformArtifactVerificationParamsOverrides::default(),
    );
    let bundle = build_artifact_bundle_input(Default::default());
    let expected_root = bundle.artifact_root;

    // Act
    let fail_res = run_future(verify_platform_and_artifact(
        &fail_deps,
        params,
        PlatformArtifactVerificationPayload {
            platform_context: build_platform_context_input(Default::default()),
            artifact_bundle: Some(bundle.clone()),
            installed_release_sequence_floor: None,
            update_schema_transition: None,
            verifier_dispatch: Some(build_verifier_dispatch()),
        },
    ))?;
    let ok_outcome = run_future(verify_platform_and_artifact(
        &ok_deps,
        params,
        PlatformArtifactVerificationPayload {
            platform_context: build_platform_context_input(Default::default()),
            artifact_bundle: Some(bundle),
            installed_release_sequence_floor: None,
            update_schema_transition: None,
            verifier_dispatch: Some(build_verifier_dispatch()),
        },
    ))??;

    // Assert
    let err = match fail_res {
        Err(err) => err,
        Ok(_) => return Err("expected confined ArtifactVerifierError".into()),
    };
    assert_eq!(err.disposition(), InstallStageDisposition::PreEffectFailure);
    assert_eq!(
        err.checkpoint(),
        Some(InstallCheckpointKind::ArtifactsAuthenticated)
    );
    assert!(
        err.downcast_inner_error_ref::<ArtifactVerifierError>()
            .is_some()
    );
    assert_eq!(
        ok_outcome.effective_service_facility,
        ServiceFacilityKind::SystemdUser
    );
    assert_eq!(ok_outcome.authenticated_artifact_root, Some(expected_root));
    assert!(ok_outcome.verifier_output.is_some());
    assert_eq!(
        ok_owned.counters.artifact_verifier.load(Ordering::SeqCst),
        1
    );
    Ok(())
} // verify_artifact_confines_port_error_and_returns_verified_outcome_on_success
