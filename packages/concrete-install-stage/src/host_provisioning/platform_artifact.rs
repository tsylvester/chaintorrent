//! Platform service-facility selection, unprivileged user-service fallback, and signed-artifact pre-execution verification (`SI-03`, `SI-04`, `SI-06`, `SI-17`, `IC-02`, `IC-03`).

use artifact_verifier_port::call::call_artifact_verifier;
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageInputSlot, ServiceFacilityKind,
    TargetOperatingSystem, UpdateSchemaTransitionKind,
};
use install_stage_port::port::MIN_RELEASE_SEQUENCE;

use crate::declaration::CoordinatorDeclarationError;
use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};
use crate::settings::ServiceElevationPolicy;

use super::interface::{
    HostProvisioningDeps, HostProvisioningFuture, PlatformArtifactVerificationOutcome,
    PlatformArtifactVerificationParams, PlatformArtifactVerificationPayload,
};

/// Projects any supported target operating system onto its persistent unprivileged user daemon service facility (`SI-03`, `SI-06`, `IC-03`).
#[must_use]
pub(crate) const fn unprivileged_service_facility_for_os(
    operating_system: TargetOperatingSystem,
) -> ServiceFacilityKind {
    match operating_system {
        TargetOperatingSystem::Linux => ServiceFacilityKind::SystemdUser,
        TargetOperatingSystem::MacOs => ServiceFacilityKind::LaunchdUserAgent,
        TargetOperatingSystem::Windows => ServiceFacilityKind::WindowsScheduledTask,
    }
}

fn is_release_sequence_invalid(
    operation: InstallOperationKind,
    release_sequence: u64,
    installed_floor: Option<u64>,
    schema_transition: Option<UpdateSchemaTransitionKind>,
) -> bool {
    if release_sequence < MIN_RELEASE_SEQUENCE {
        return true;
    }
    let Some(floor) = installed_floor else {
        return false;
    };
    match operation {
        InstallOperationKind::SignedAtomicUpdate => match schema_transition {
            Some(UpdateSchemaTransitionKind::ForwardAdditiveMigration) => release_sequence <= floor,
            Some(UpdateSchemaTransitionKind::RollbackPreviousVersion) => release_sequence >= floor,
            Some(UpdateSchemaTransitionKind::NoSchemaChange) | None => release_sequence < floor,
        },
        InstallOperationKind::CleanInstall
        | InstallOperationKind::IdempotentReinstall
        | InstallOperationKind::ResumeInterrupted
        | InstallOperationKind::StoreRootMigration
        | InstallOperationKind::Repair
        | InstallOperationKind::StatePreservingUninstall => release_sequence < floor,
    }
}

/// Resolves the effective OS service facility under elevation policy and authenticates any supplied native release artifact bundle through `call_artifact_verifier` (`SI-03`, `SI-04`, `SI-06`, `SI-17`, `IC-02`, `IC-03`).
pub(crate) fn verify_platform_and_artifact<'a>(
    deps: &'a HostProvisioningDeps<'a>,
    params: PlatformArtifactVerificationParams<'a>,
    payload: PlatformArtifactVerificationPayload,
) -> HostProvisioningFuture<'a, PlatformArtifactVerificationOutcome> {
    Box::pin(async move {
        let requested_facility = params.platform.service_facility();
        let policy = params.settings.service_elevation_policy();

        if !params.settings.admits_service_facility(requested_facility) {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Declaration(Box::new(
                        CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy {
                            facility: requested_facility,
                            policy,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::PlatformDetected),
                },
            ));
        }

        let detected = &payload.platform_context.detected_service_facilities;
        let direct_usable = detected.contains(&requested_facility)
            && (!requested_facility.requires_elevation()
                || payload.platform_context.elevation_available);

        let effective_service_facility = if direct_usable {
            requested_facility
        } else {
            let fallback = unprivileged_service_facility_for_os(params.platform.operating_system());
            if requested_facility.requires_elevation()
                && policy == ServiceElevationPolicy::PreferUserServiceFallback
                && detected.contains(&fallback)
            {
                fallback
            } else {
                return Err(InstallCoordinatorError::from_refusal(
                    InstallCoordinatorRefusalErrorParams {
                        refusal: InstallCoordinatorRefusal::Declaration(Box::new(
                            CoordinatorDeclarationError::ServiceFacilityDisallowedByPolicy {
                                facility: requested_facility,
                                policy,
                            },
                        )),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::PlatformDetected),
                    },
                ));
            }
        };

        let Some(artifact) = payload.artifact_bundle else {
            return Ok(PlatformArtifactVerificationOutcome {
                effective_service_facility,
                authenticated_artifact_root: None,
                verifier_output: None,
            });
        };

        if !params
            .settings
            .admits_artifact_byte_length(artifact.artifact_byte_length)
        {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::ArtifactCeilingExceeded {
                        actual_bytes: artifact.artifact_byte_length,
                        max_bytes: params.settings.max_install_artifact_bytes(),
                    },
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        }

        if artifact.operating_system != params.platform.operating_system()
            || artifact.architecture != params.platform.architecture()
        {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Composition(Box::new(
                        InstallStageCompositionRefusal::ArtifactPlatformMismatch {
                            expected_operating_system: params.platform.operating_system(),
                            actual_operating_system: artifact.operating_system,
                            expected_architecture: params.platform.architecture(),
                            actual_architecture: artifact.architecture,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        }

        if artifact.artifact_verifier != params.platform.artifact_verifier() {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Composition(Box::new(
                        InstallStageCompositionRefusal::ArtifactVerifierMismatch {
                            expected_verifier: params.platform.artifact_verifier(),
                            actual_verifier: artifact.artifact_verifier,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        }

        if is_release_sequence_invalid(
            params.operation,
            artifact.release_sequence,
            payload.installed_release_sequence_floor,
            payload.update_schema_transition,
        ) {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Composition(Box::new(
                        InstallStageCompositionRefusal::MissingRequiredInputSlot {
                            operation: params.operation,
                            slot: InstallStageInputSlot::ArtifactBundle,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        }

        let Some(dispatch) = payload.verifier_dispatch else {
            return Err(InstallCoordinatorError::from_refusal(
                InstallCoordinatorRefusalErrorParams {
                    refusal: InstallCoordinatorRefusal::Composition(Box::new(
                        InstallStageCompositionRefusal::MissingRequiredInputSlot {
                            operation: params.operation,
                            slot: InstallStageInputSlot::ArtifactBundle,
                        },
                    )),
                    disposition_override: None,
                    operation: Some(params.operation),
                    checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                },
            ));
        };

        let verifier_output =
            call_artifact_verifier(deps.artifact_verifier, dispatch.params, dispatch.payload)
                .await
                .map_err(|err| {
                    InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                        inner: InstallCoordinatorInnerError::from(err),
                        disposition_override: None,
                        operation: Some(params.operation),
                        checkpoint: Some(InstallCheckpointKind::ArtifactsAuthenticated),
                    })
                })?;

        Ok(PlatformArtifactVerificationOutcome {
            effective_service_facility,
            authenticated_artifact_root: Some(artifact.artifact_root),
            verifier_output: Some(verifier_output),
        })
    })
}
