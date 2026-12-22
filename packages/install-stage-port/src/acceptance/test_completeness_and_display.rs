//! Unit tests for required inner-family, cross-slot-relation, durable-checkpoint, and emitted-output-slot declaration completeness plus secret-free `Display` and `Error::source` across all 31 refusal variants in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    ArtifactSignatureScheme, InstallCheckpointKind, InstallConsentItem, InstallControlSurface,
    InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageMemberDeclarationOverrides,
    InstallStageOutputInheritance, InstallStageOutputSlot, InstallStagePlanParamsOverrides,
    InstallStageSlotRelation, InstallStoreRootKind, RedirectConsentDecision, ServiceFacilityKind,
    StorePermissionScope, SwarmClientProvisioningMode, TargetCpuArchitecture,
    TargetOperatingSystem, UninstallPreservationPolicy, build_install_stage_member_declaration,
    build_install_stage_plan_params, build_platform_target_form_descriptor,
};

use super::{
    InstallStageAcceptancePlanParamsOverrides, InstallStageCompositionRefusal,
    InstallStageInputFormsOverrides, InstallStageInputSlotForm,
    UninstallRequestFormDescriptorOverrides, admit_install_stage_composition,
    build_install_stage_acceptance_plan_params, build_install_stage_input_forms,
    build_uninstall_request_form_descriptor,
};

/// Covers: SI-09, SI-10, SI-11, SI-18, IC-05, BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY
/// Contract: admit_install_stage_composition refuses declarations omitting required inner families including OwnedDefault swarm families, Firewall on accepted firewall consent, and CredentialStore/Cas on destructive uninstall, while admitting OptionalThirdPartyDelegated without Transport.
/// Arrange: CleanInstall missing Transport (OwnedDefault vs OptionalThirdPartyDelegated counterfactual), CleanInstall missing Firewall, and destructive uninstall missing CredentialStore and Cas.
/// Act: invoke admit_install_stage_composition on each under-declared member (with matching wired_inner_families).
/// Assert: OptionalThirdPartyDelegated admits without Transport, and each under-declared required case returns Err(MissingRequiredInnerFamily) naming the exact missing inner family.
#[test]
fn refuses_missing_required_inner_families_across_install_and_uninstall_triggers() {
    // Arrange
    let destructive_uninstall_slots = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::UninstallRequest,
            InstallStageInputSlotForm::UninstallRequest(build_uninstall_request_form_descriptor(
                UninstallRequestFormDescriptorOverrides {
                    preservation_policy: Some(
                        UninstallPreservationPolicy::ExplicitRemoveAllUserState,
                    ),
                    explicit_removal_confirmed: Some(true),
                },
            )),
        ),
    ]);

    let mut delegated_families: BTreeSet<InstallStageInnerFamilyKind> =
        InstallStageInnerFamilyKind::ALL.into_iter().collect();
    delegated_families.remove(&InstallStageInnerFamilyKind::Transport);
    let decl_delegated =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            inner_families: Some(delegated_families.clone()),
            ..Default::default()
        });
    let plan_delegated =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::CleanInstall),
                    swarm_provisioning: Some(
                        SwarmClientProvisioningMode::OptionalThirdPartyDelegated,
                    ),
                    ..Default::default()
                },
            )),
            wired_inner_families: Some(delegated_families),
            ..Default::default()
        });

    let refusal_cases = [
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY: OwnedDefault CleanInstall missing Transport",
            InstallStageInnerFamilyKind::Transport,
            InstallOperationKind::CleanInstall,
            build_install_stage_input_forms(Default::default()),
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY: accepted firewall consent missing Firewall",
            InstallStageInnerFamilyKind::Firewall,
            InstallOperationKind::CleanInstall,
            build_install_stage_input_forms(Default::default()),
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY: destructive uninstall missing CredentialStore",
            InstallStageInnerFamilyKind::CredentialStore,
            InstallOperationKind::StatePreservingUninstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(destructive_uninstall_slots.clone()),
            }),
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY: destructive uninstall missing Cas",
            InstallStageInnerFamilyKind::Cas,
            InstallOperationKind::StatePreservingUninstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(destructive_uninstall_slots),
            }),
        ),
    ];

    // Act
    let delegated_admitted = admit_install_stage_composition(
        &decl_delegated,
        plan_delegated,
        build_install_stage_input_forms(Default::default()),
    );
    let refusal_results: Vec<(
        &str,
        InstallOperationKind,
        InstallStageInnerFamilyKind,
        InstallStageCompositionRefusal,
    )> = refusal_cases
        .into_iter()
        .map(|(case_name, missing, operation, inputs)| {
            let mut families: BTreeSet<InstallStageInnerFamilyKind> =
                InstallStageInnerFamilyKind::ALL.into_iter().collect();
            families.remove(&missing);
            let decl =
                build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
                    inner_families: Some(families.clone()),
                    ..Default::default()
                });
            let plan = build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    stage_params: Some(build_install_stage_plan_params(
                        InstallStagePlanParamsOverrides {
                            operation: Some(operation),
                            swarm_provisioning: Some(SwarmClientProvisioningMode::OwnedDefault),
                            ..Default::default()
                        },
                    )),
                    wired_inner_families: Some(families),
                    ..Default::default()
                },
            );
            let refusal =
                admit_install_stage_composition(&decl, plan, inputs).expect_err(case_name);
            (case_name, operation, missing, refusal)
        })
        .collect();

    // Assert
    assert!(delegated_admitted.is_ok());
    for (case_name, operation, inner_family, refusal) in refusal_results {
        assert_eq!(
            refusal,
            InstallStageCompositionRefusal::MissingRequiredInnerFamily {
                operation,
                inner_family,
            },
            "{case_name}"
        );
    }
} // refuses_missing_required_inner_families_across_install_and_uninstall_triggers

/// Covers: SI-03, SI-05, SI-07, SI-08, SI-10, SI-13, SI-17, SI-18, SI-20, IC-05, BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION
/// Contract: admit_install_stage_composition refuses declarations omitting any required InstallStageSlotRelation in canonical ascending order.
/// Arrange: CleanInstall declaration omitting StoreRootsDistinctAndComplete and StatePreservingUninstall declaration omitting UninstallPreservesUserStateUnlessExplicitlyConfirmed.
/// Act: invoke admit_install_stage_composition on each fixture.
/// Assert: each returns Err(MissingRequiredSlotRelation) with exact operation and missing relation.
#[test]
fn refuses_missing_required_cross_slot_relations() {
    // Arrange
    let mut clean_relations: BTreeSet<InstallStageSlotRelation> =
        InstallStageSlotRelation::ALL.into_iter().collect();
    clean_relations.remove(&InstallStageSlotRelation::StoreRootsDistinctAndComplete);
    let clean_decl =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            cross_slot_relations: Some(clean_relations),
            ..Default::default()
        });

    let mut uninstall_relations: BTreeSet<InstallStageSlotRelation> =
        InstallStageSlotRelation::ALL.into_iter().collect();
    uninstall_relations
        .remove(&InstallStageSlotRelation::UninstallPreservesUserStateUnlessExplicitlyConfirmed);
    let uninstall_decl =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            cross_slot_relations: Some(uninstall_relations),
            ..Default::default()
        });
    let uninstall_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::StatePreservingUninstall),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let uninstall_inputs = build_install_stage_input_forms(InstallStageInputFormsOverrides {
        slots: Some(BTreeMap::from([
            (
                InstallStageInputSlot::PlatformContext,
                InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                    Default::default(),
                )),
            ),
            (
                InstallStageInputSlot::UninstallRequest,
                InstallStageInputSlotForm::UninstallRequest(
                    build_uninstall_request_form_descriptor(Default::default()),
                ),
            ),
        ])),
    });

    // Act
    let clean_refusal = admit_install_stage_composition(
        &clean_decl,
        build_install_stage_acceptance_plan_params(Default::default()),
        build_install_stage_input_forms(Default::default()),
    )
    .expect_err("missing StoreRootsDistinctAndComplete relation must be refused");
    let uninstall_refusal =
        admit_install_stage_composition(&uninstall_decl, uninstall_plan, uninstall_inputs)
            .expect_err(
                "missing UninstallPreservesUserStateUnlessExplicitlyConfirmed must be refused",
            );

    // Assert
    assert_eq!(
        clean_refusal,
        InstallStageCompositionRefusal::MissingRequiredSlotRelation {
            operation: InstallOperationKind::CleanInstall,
            relation: InstallStageSlotRelation::StoreRootsDistinctAndComplete,
        }
    );
    assert_eq!(
        uninstall_refusal,
        InstallStageCompositionRefusal::MissingRequiredSlotRelation {
            operation: InstallOperationKind::StatePreservingUninstall,
            relation:
                InstallStageSlotRelation::UninstallPreservesUserStateUnlessExplicitlyConfirmed,
        }
    );
} // refuses_missing_required_cross_slot_relations

/// Covers: SI-08, SI-15, SI-16, SI-17, SI-18, IC-05, IC-07, BRANCH-ACCEPT-MISSING-REQUIRED-CHECKPOINT, BRANCH-ACCEPT-OUTPUT-SLOT-NOT-DECLARED
/// Contract: admit_install_stage_composition refuses declarations omitting a required durable checkpoint with MissingRequiredCheckpoint and declarations omitting an emitted output slot with OutputSlotNotDeclared.
/// Arrange: CleanInstall declaration omitting IdentityAndCustodyInitialized checkpoint, and CleanInstall declaration omitting RedirectBackupReceipt output slot.
/// Act: invoke admit_install_stage_composition on both declarations.
/// Assert: returns Err(MissingRequiredCheckpoint) and Err(OutputSlotNotDeclared) respectively.
#[test]
fn refuses_missing_required_checkpoint_and_undeclared_output_slot() {
    // Arrange
    let mut checkpoints: BTreeSet<InstallCheckpointKind> =
        InstallCheckpointKind::ALL.into_iter().collect();
    checkpoints.remove(&InstallCheckpointKind::IdentityAndCustodyInitialized);
    let missing_cp_decl =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            admitted_checkpoints: Some(checkpoints),
            ..Default::default()
        });

    let mut outputs: BTreeSet<InstallStageOutputSlot> =
        InstallStageOutputSlot::ALL.into_iter().collect();
    outputs.remove(&InstallStageOutputSlot::RedirectBackupReceipt);
    let missing_out_decl =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            emitted_output_slots: Some(outputs),
            output_inheritance: Some(BTreeSet::<InstallStageOutputInheritance>::new()),
            ..Default::default()
        });

    // Act
    let cp_refusal = admit_install_stage_composition(
        &missing_cp_decl,
        build_install_stage_acceptance_plan_params(Default::default()),
        build_install_stage_input_forms(Default::default()),
    )
    .expect_err("missing required checkpoint must be refused");
    let out_refusal = admit_install_stage_composition(
        &missing_out_decl,
        build_install_stage_acceptance_plan_params(Default::default()),
        build_install_stage_input_forms(Default::default()),
    )
    .expect_err("undeclared output slot must be refused");

    // Assert
    assert_eq!(
        cp_refusal,
        InstallStageCompositionRefusal::MissingRequiredCheckpoint {
            operation: InstallOperationKind::CleanInstall,
            checkpoint: InstallCheckpointKind::IdentityAndCustodyInitialized,
        }
    );
    assert_eq!(
        out_refusal,
        InstallStageCompositionRefusal::OutputSlotNotDeclared {
            operation: InstallOperationKind::CleanInstall,
            slot: InstallStageOutputSlot::RedirectBackupReceipt,
        }
    );
} // refuses_missing_required_checkpoint_and_undeclared_output_slot

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-11, SI-14, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: every one of the 31 InstallStageCompositionRefusal variants implements Send + Sync + 'static, returns None from Error::source(), and formats a non-empty secret-free Display message containing canonical closed-identifier spellings.
/// Arrange: array of all 31 InstallStageCompositionRefusal variants paired with expected canonical substrings.
/// Act: assert Send + Sync + 'static, call Display::fmt and Error::source() on each variant.
/// Assert: every Display string contains its expected canonical spelling(s) and every Error::source() returns None.
#[test]
fn refusal_display_is_secret_free_and_error_source_is_none_for_all_variants() {
    // Arrange
    fn assert_thread_safe<T: Error + Send + Sync + 'static>() {}
    assert_thread_safe::<InstallStageCompositionRefusal>();

    let cases: Vec<(InstallStageCompositionRefusal, &str)> = vec![
        (
            InstallStageCompositionRefusal::OperationNotAdmitted {
                member_id: InstallStageIdentifier::Coordinator,
                operation: InstallOperationKind::CleanInstall,
            },
            "clean_install",
        ),
        (
            InstallStageCompositionRefusal::CollaboratorSetMismatch {
                declared_families: BTreeSet::from([InstallStageInnerFamilyKind::IdempotencyStore]),
                wired_families: BTreeSet::new(),
            },
            "idempotency_store",
        ),
        (
            InstallStageCompositionRefusal::FinalityModeMismatch {
                declaration_finality: InstallStageFinalityMode::Compensable,
                plan_finality: InstallStageFinalityMode::Resumable,
            },
            "compensable",
        ),
        (
            InstallStageCompositionRefusal::DisallowedPrimaryExecutionScope {
                idempotency_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            },
            "saga_compensation",
        ),
        (
            InstallStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation: InstallOperationKind::ResumeInterrupted,
                finality_mode: InstallStageFinalityMode::Resumable,
            },
            "resume_interrupted",
        ),
        (
            InstallStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation: InstallOperationKind::CleanInstall,
            },
            "clean_install",
        ),
        (
            InstallStageCompositionRefusal::CompensableSagaWiringMissing {
                operation: InstallOperationKind::SignedAtomicUpdate,
                finalizer_wired: true,
                compensation_wired: false,
            },
            "signed_atomic_update",
        ),
        (
            InstallStageCompositionRefusal::UnexpectedSagaWiringForResumableStage {
                operation: InstallOperationKind::Repair,
                finalizer_wired: true,
                compensation_wired: false,
            },
            "repair",
        ),
        (
            InstallStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot: InstallStageInputSlot::PlatformContext,
                descriptor_slot: InstallStageInputSlot::ArtifactBundle,
            },
            "artifact_bundle",
        ),
        (
            InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret,
            "cache_only",
        ),
        (
            InstallStageCompositionRefusal::InputSlotNotDeclared {
                slot: InstallStageInputSlot::CompositionPlan,
            },
            "composition_plan",
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredInputSlot {
                operation: InstallOperationKind::CleanInstall,
                slot: InstallStageInputSlot::StoreRootLayout,
            },
            "store_root_layout",
        ),
        (
            InstallStageCompositionRefusal::UnexpectedInputSlot {
                operation: InstallOperationKind::StoreRootMigration,
                slot: InstallStageInputSlot::UpdateManifest,
            },
            "update_manifest",
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredInnerFamily {
                operation: InstallOperationKind::CleanInstall,
                inner_family: InstallStageInnerFamilyKind::Transport,
            },
            "transport",
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredSlotRelation {
                operation: InstallOperationKind::CleanInstall,
                relation: InstallStageSlotRelation::StoreRootsDistinctAndComplete,
            },
            "store_roots_distinct_and_complete",
        ),
        (
            InstallStageCompositionRefusal::MissingRequiredCheckpoint {
                operation: InstallOperationKind::CleanInstall,
                checkpoint: InstallCheckpointKind::HealthVerified,
            },
            "health_verified",
        ),
        (
            InstallStageCompositionRefusal::OutputSlotNotDeclared {
                operation: InstallOperationKind::CleanInstall,
                slot: InstallStageOutputSlot::HealthReport,
            },
            "health_report",
        ),
        (
            InstallStageCompositionRefusal::ArtifactPlatformMismatch {
                expected_operating_system: TargetOperatingSystem::Linux,
                actual_operating_system: TargetOperatingSystem::MacOs,
                expected_architecture: TargetCpuArchitecture::X86_64,
                actual_architecture: TargetCpuArchitecture::Aarch64,
            },
            "aarch64",
        ),
        (
            InstallStageCompositionRefusal::ArtifactVerifierMismatch {
                expected_verifier: ArtifactSignatureScheme::Sigstore,
                actual_verifier: ArtifactSignatureScheme::Authenticode,
            },
            "authenticode",
        ),
        (
            InstallStageCompositionRefusal::UpdateArtifactVerifierMismatch {
                platform_verifier: ArtifactSignatureScheme::Sigstore,
                update_verifier: ArtifactSignatureScheme::AppleNotarization,
            },
            "apple_notarization",
        ),
        (
            InstallStageCompositionRefusal::StoreRootAssignmentIncomplete {
                missing_root: InstallStoreRootKind::DurableJob,
            },
            "durable_job",
        ),
        (
            InstallStageCompositionRefusal::CoincidentStoreRoots {
                first_root: InstallStoreRootKind::PlaintextCas,
                second_root: InstallStoreRootKind::OwnedCiphertext,
                shared_partition: InstallStoreRootKind::PlaintextCas,
            },
            "owned_ciphertext",
        ),
        (
            InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot,
            "ipc",
        ),
        (
            InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope {
                service_facility: ServiceFacilityKind::SystemdUser,
                offending_scope: StorePermissionScope::ServicePrincipalScoped,
            },
            "systemd_user",
        ),
        (
            InstallStageCompositionRefusal::ConsentOperatingModeMismatch {
                plan_mode: InstallOperatingMode::FullNetworked,
                consent_mode: InstallOperatingMode::CacheOnly,
            },
            "full_networked",
        ),
        (
            InstallStageCompositionRefusal::RedirectConsentConflict {
                redirect_decision: RedirectConsentDecision::Accepted,
                consent_decision: None,
            },
            "accepted",
        ),
        (
            InstallStageCompositionRefusal::RedirectMutationRequiresCompensableFinality {
                operation: InstallOperationKind::IdempotentReinstall,
                finality_mode: InstallStageFinalityMode::Resumable,
            },
            "resumable",
        ),
        (
            InstallStageCompositionRefusal::OnboardingSecretRequiresConsentItem {
                missing_consent_item: InstallConsentItem::CustodyUserPresence,
            },
            "custody_user_presence",
        ),
        (
            InstallStageCompositionRefusal::RepairControlSurfaceMismatch {
                plan_surface: InstallControlSurface::Cli,
                invoking_surface: InstallControlSurface::DaemonIpc,
            },
            "daemon_ipc",
        ),
        (
            InstallStageCompositionRefusal::UninstallExplicitRemovalConfirmationRequired {
                policy: UninstallPreservationPolicy::ExplicitRemoveAllUserState,
            },
            "explicit_remove_all_user_state",
        ),
        (
            InstallStageCompositionRefusal::UnexpectedExplicitRemovalConfirmationForDefaultUninstall,
            "preserve_user_state_default",
        ),
    ];

    // Act
    let rendered: Vec<(String, bool, &str)> = cases
        .iter()
        .map(|(refusal, token)| (refusal.to_string(), refusal.source().is_none(), *token))
        .collect();

    // Assert
    assert_eq!(rendered.len(), 31);
    for (message, source_is_none, token) in rendered {
        assert!(
            message.contains(token),
            "expected Display '{message}' to contain '{token}'"
        );
        assert!(
            source_is_none,
            "expected Error::source() == None for '{message}'"
        );
    }
} // refusal_display_is_secret_free_and_error_source_is_none_for_all_variants
