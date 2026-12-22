//! Platform/artifact/update verification, six-store-root isolation, unprivileged permission scope, consent, redirect, onboarding-secret, repair, and uninstall checks for [`super`].

use std::collections::BTreeMap;

use crate::declaration::{
    InstallConsentItem, InstallStageFinalityMode, InstallStageMemberDeclaration,
    InstallStoreRootKind, RedirectConsentDecision, StorePermissionScope,
};

use super::interface::{InstallStageAcceptancePlanParams, InstallStageCompositionRefusal};
use super::validation::ExtractedInstallStageInputs;

fn validate_platform_artifact_and_update(
    inputs: &ExtractedInstallStageInputs<'_>,
) -> Result<(), InstallStageCompositionRefusal> {
    let platform = inputs.platform;
    if let Some(artifact) = inputs.artifact {
        if artifact.operating_system != platform.operating_system()
            || artifact.architecture != platform.architecture()
        {
            return Err(InstallStageCompositionRefusal::ArtifactPlatformMismatch {
                expected_operating_system: platform.operating_system(),
                actual_operating_system: artifact.operating_system,
                expected_architecture: platform.architecture(),
                actual_architecture: artifact.architecture,
            });
        }
        if artifact.artifact_verifier != platform.artifact_verifier() {
            return Err(InstallStageCompositionRefusal::ArtifactVerifierMismatch {
                expected_verifier: platform.artifact_verifier(),
                actual_verifier: artifact.artifact_verifier,
            });
        }
    }
    if let Some(update) = inputs.update
        && update.artifact_verifier() != platform.artifact_verifier()
    {
        return Err(
            InstallStageCompositionRefusal::UpdateArtifactVerifierMismatch {
                platform_verifier: platform.artifact_verifier(),
                update_verifier: update.artifact_verifier(),
            },
        );
    }
    Ok(())
}

fn validate_store_root_isolation(
    inputs: &ExtractedInstallStageInputs<'_>,
) -> Result<(), InstallStageCompositionRefusal> {
    let Some(store_layout) = inputs.store_layout else {
        return Ok(());
    };
    for root in InstallStoreRootKind::ALL {
        if !store_layout.root_target_assignments.contains_key(&root) {
            return Err(
                InstallStageCompositionRefusal::StoreRootAssignmentIncomplete {
                    missing_root: root,
                },
            );
        }
    }
    let mut seen_partitions: BTreeMap<InstallStoreRootKind, InstallStoreRootKind> = BTreeMap::new();
    for root in InstallStoreRootKind::ALL {
        if let Some(&shared_partition) = store_layout.root_target_assignments.get(&root)
            && let Some(first_root) = seen_partitions.insert(shared_partition, root)
        {
            return Err(InstallStageCompositionRefusal::CoincidentStoreRoots {
                first_root,
                second_root: root,
                shared_partition,
            });
        }
    }
    if !store_layout.ipc_isolated_from_store_roots {
        return Err(InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot);
    }
    let service_facility = inputs.platform.service_facility();
    if !service_facility.requires_elevation() {
        for root in InstallStoreRootKind::ALL {
            if store_layout.layout.root_scopes().get(&root)
                == Some(&StorePermissionScope::ServicePrincipalScoped)
            {
                return Err(
                    InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope {
                        service_facility,
                        offending_scope: StorePermissionScope::ServicePrincipalScoped,
                    },
                );
            }
        }
        if store_layout.layout.ipc_endpoint_scope() == StorePermissionScope::ServicePrincipalScoped
        {
            return Err(
                InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope {
                    service_facility,
                    offending_scope: StorePermissionScope::ServicePrincipalScoped,
                },
            );
        }
    }
    Ok(())
}

fn validate_consent_redirect_secret_repair_and_uninstall(
    declaration: &InstallStageMemberDeclaration,
    plan_params: &InstallStageAcceptancePlanParams,
    inputs: &ExtractedInstallStageInputs<'_>,
) -> Result<(), InstallStageCompositionRefusal> {
    let operation = plan_params.stage_params.operation();
    let plan_mode = plan_params.stage_params.operating_mode();
    if let Some(consent) = inputs.consent
        && consent.operating_mode() != plan_mode
    {
        return Err(
            InstallStageCompositionRefusal::ConsentOperatingModeMismatch {
                plan_mode,
                consent_mode: consent.operating_mode(),
            },
        );
    }
    if let Some(redirect_config) = inputs.redirect_config {
        let redirect_decision = redirect_config.consent_decision();
        let consent_decision = inputs.consent.and_then(|consent| {
            consent
                .item_decisions()
                .get(&InstallConsentItem::PackageManagerRedirect)
                .copied()
        });
        let conflict = match redirect_decision {
            RedirectConsentDecision::Accepted => {
                consent_decision != Some(RedirectConsentDecision::Accepted)
            }
            RedirectConsentDecision::Declined => {
                consent_decision == Some(RedirectConsentDecision::Accepted)
            }
        };
        if conflict {
            return Err(InstallStageCompositionRefusal::RedirectConsentConflict {
                redirect_decision,
                consent_decision,
            });
        }
        if redirect_config.requires_backup_snapshot()
            && declaration.finality_mode() != InstallStageFinalityMode::Compensable
        {
            return Err(
                InstallStageCompositionRefusal::RedirectMutationRequiresCompensableFinality {
                    operation,
                    finality_mode: declaration.finality_mode(),
                },
            );
        }
    }
    if inputs.onboarding_secret.is_some() {
        for item in [
            InstallConsentItem::CustodyUserPresence,
            InstallConsentItem::RecoveryConfirmation,
        ] {
            let accepted = inputs.consent.is_some_and(|consent| {
                consent.item_decisions().get(&item) == Some(&RedirectConsentDecision::Accepted)
            });
            if !accepted {
                return Err(
                    InstallStageCompositionRefusal::OnboardingSecretRequiresConsentItem {
                        missing_consent_item: item,
                    },
                );
            }
        }
    }
    if let Some(repair) = inputs.repair
        && repair.invoking_surface() != plan_params.stage_params.control_surface()
    {
        return Err(
            InstallStageCompositionRefusal::RepairControlSurfaceMismatch {
                plan_surface: plan_params.stage_params.control_surface(),
                invoking_surface: repair.invoking_surface(),
            },
        );
    }
    if let Some(uninstall) = inputs.uninstall {
        if uninstall
            .preservation_policy
            .requires_explicit_removal_confirmation()
        {
            if !uninstall.explicit_removal_confirmed {
                return Err(
                    InstallStageCompositionRefusal::UninstallExplicitRemovalConfirmationRequired {
                        policy: uninstall.preservation_policy,
                    },
                );
            }
        } else if uninstall.explicit_removal_confirmed {
            return Err(
                InstallStageCompositionRefusal::UnexpectedExplicitRemovalConfirmationForDefaultUninstall,
            );
        }
    }
    Ok(())
}

pub(super) fn validate_slot_domain_invariants(
    declaration: &InstallStageMemberDeclaration,
    plan_params: &InstallStageAcceptancePlanParams,
    inputs: &ExtractedInstallStageInputs<'_>,
) -> Result<(), InstallStageCompositionRefusal> {
    validate_platform_artifact_and_update(inputs)?;
    validate_store_root_isolation(inputs)?;
    validate_consent_redirect_secret_repair_and_uninstall(declaration, plan_params, inputs)
}
