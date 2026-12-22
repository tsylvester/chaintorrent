//! Unit tests for input-slot key integrity, CacheOnly secret prohibition, declaration slot coverage, required slot completeness, and extraneous slot refusal in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallOperationKind, InstallStageInputSlot,
    InstallStageMemberDeclarationOverrides, InstallStageOutputInheritance,
    InstallStagePlanParamsOverrides, RepairComponentKind, RepairFormDescriptorOverrides,
    build_install_composition_form_descriptor, build_install_stage_member_declaration,
    build_install_stage_plan_params, build_onboarding_secret_form_descriptor,
    build_platform_target_form_descriptor, build_repair_form_descriptor,
    build_update_form_descriptor,
};

use super::{
    InstallStageAcceptancePlanParamsOverrides, InstallStageCompositionRefusal,
    InstallStageInputFormsOverrides, InstallStageInputSlotForm, admit_install_stage_composition,
    build_artifact_bundle_form_descriptor, build_install_stage_acceptance_plan_params,
    build_install_stage_input_forms, build_store_root_isolation_form_descriptor,
    build_uninstall_request_form_descriptor,
};

/// Covers: IC-05, BRANCH-ACCEPT-INPUT-SLOT-KEY-MISMATCH
/// Contract: admit_install_stage_composition refuses any input_forms.slots entry whose map key disagrees with the descriptor variant's input_slot().
/// Arrange: input map storing ArtifactBundle descriptor under the PlatformContext key.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(InputSlotKeyMismatch { map_slot: PlatformContext, descriptor_slot: ArtifactBundle }).
#[test]
fn refuses_input_slot_key_mismatch_in_ascending_order() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params = build_install_stage_acceptance_plan_params(Default::default());
    let mut slots = build_install_stage_input_forms(Default::default()).slots;
    slots.insert(
        InstallStageInputSlot::PlatformContext,
        InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
            Default::default(),
        )),
    );

    // Act
    let refusal = admit_install_stage_composition(
        &declaration,
        plan_params,
        build_install_stage_input_forms(InstallStageInputFormsOverrides { slots: Some(slots) }),
    )
    .expect_err("mismatched map key and descriptor variant must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::InputSlotKeyMismatch {
            map_slot: InstallStageInputSlot::PlatformContext,
            descriptor_slot: InstallStageInputSlot::ArtifactBundle,
        }
    );
} // refuses_input_slot_key_mismatch_in_ascending_order

/// Covers: SI-20, BRANCH-ACCEPT-CACHE-ONLY-FORBIDS-ONBOARDING-SECRET
/// Contract: admit_install_stage_composition refuses OnboardingSecret under CacheOnly mode ahead of declaration-slot scans.
/// Arrange: CacheOnly plan paired with a declaration omitting OnboardingSecret and an input map supplying OnboardingSecret.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(CacheOnlyForbidsOnboardingSecret) rather than InputSlotNotDeclared.
#[test]
fn refuses_onboarding_secret_in_cache_only_mode_ahead_of_declaration_slot_scan() {
    // Arrange
    let mut accepted: BTreeSet<InstallStageInputSlot> =
        InstallStageInputSlot::ALL.into_iter().collect();
    accepted.remove(&InstallStageInputSlot::OnboardingSecret);
    let declaration =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            accepted_input_slots: Some(accepted),
            ..Default::default()
        });
    let plan_params =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operating_mode: Some(InstallOperatingMode::CacheOnly),
                    identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let input_forms = build_install_stage_input_forms(Default::default());

    // Act
    let refusal = admit_install_stage_composition(&declaration, plan_params, input_forms)
        .expect_err("OnboardingSecret under CacheOnly must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret
    );
} // refuses_onboarding_secret_in_cache_only_mode_ahead_of_declaration_slot_scan

/// Covers: IC-05, BRANCH-ACCEPT-INPUT-SLOT-NOT-DECLARED
/// Contract: admit_install_stage_composition refuses any supplied input slot absent from declaration.accepted_input_slots() in canonical ascending order.
/// Arrange: declaration omitting ArtifactBundle from accepted_input_slots paired with default CleanInstall inputs.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(InputSlotNotDeclared { slot: ArtifactBundle }).
#[test]
fn refuses_supplied_input_slot_not_declared_on_member() {
    // Arrange
    let mut accepted: BTreeSet<InstallStageInputSlot> =
        InstallStageInputSlot::ALL.into_iter().collect();
    accepted.remove(&InstallStageInputSlot::ArtifactBundle);
    let declaration =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            accepted_input_slots: Some(accepted),
            output_inheritance: Some(BTreeSet::<InstallStageOutputInheritance>::new()),
            ..Default::default()
        });
    let plan_params = build_install_stage_acceptance_plan_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());

    // Act
    let refusal = admit_install_stage_composition(&declaration, plan_params, input_forms)
        .expect_err("undeclared input slot must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::InputSlotNotDeclared {
            slot: InstallStageInputSlot::ArtifactBundle,
        }
    );
} // refuses_supplied_input_slot_not_declared_on_member

/// Covers: SI-01, SI-02, SI-11, SI-14, SI-15, SI-16, SI-17, SI-18, IC-01, IC-05, BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT
/// Contract: admit_install_stage_composition refuses missing required slots across CleanInstall, IdempotentReinstall, ResumeInterrupted, StoreRootMigration, Repair (including component-derived Binaries, StorePermissions, AdapterComposition slots), SignedAtomicUpdate, and StatePreservingUninstall in canonical order.
/// Arrange: table of incomplete input maps spanning all seven operations and each Repair component-derived required slot.
/// Act: invoke admit_install_stage_composition on each case.
/// Assert: each returns Err(MissingRequiredInputSlot { operation, slot }) matching the exact first missing slot.
#[test]
fn refuses_missing_required_input_slots_across_all_operations_and_repair_components() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let platform_only = BTreeMap::from([(
        InstallStageInputSlot::PlatformContext,
        InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
            Default::default(),
        )),
    )]);

    let mut clean_missing_secret = build_install_stage_input_forms(Default::default()).slots;
    clean_missing_secret.remove(&InstallStageInputSlot::OnboardingSecret);

    let mut reinstall_missing_redirect = build_install_stage_input_forms(Default::default()).slots;
    reinstall_missing_redirect.remove(&InstallStageInputSlot::OnboardingSecret);
    reinstall_missing_redirect.remove(&InstallStageInputSlot::RedirectConfig);

    let repair_binaries = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::RepairRequest,
            InstallStageInputSlotForm::RepairRequest(build_repair_form_descriptor(
                RepairFormDescriptorOverrides {
                    target_components: Some(BTreeSet::from([
                        RepairComponentKind::Binaries,
                        RepairComponentKind::StorePermissions,
                        RepairComponentKind::AdapterComposition,
                    ])),
                    ..Default::default()
                },
            )),
        ),
    ]);
    let mut repair_store_perms = repair_binaries.clone();
    repair_store_perms.insert(
        InstallStageInputSlot::ArtifactBundle,
        InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
            Default::default(),
        )),
    );
    let mut repair_adapter_comp = repair_store_perms.clone();
    repair_adapter_comp.insert(
        InstallStageInputSlot::StoreRootLayout,
        InstallStageInputSlotForm::StoreRootLayout(build_store_root_isolation_form_descriptor(
            Default::default(),
        )),
    );
    let update_missing_manifest = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::CompositionPlan,
            InstallStageInputSlotForm::CompositionPlan(build_install_composition_form_descriptor(
                Default::default(),
            )),
        ),
    ]);

    let cases = [
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: CleanInstall missing OnboardingSecret",
            InstallOperationKind::CleanInstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(clean_missing_secret),
            }),
            InstallStageInputSlot::OnboardingSecret,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: IdempotentReinstall missing RedirectConfig",
            InstallOperationKind::IdempotentReinstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(reinstall_missing_redirect.clone()),
            }),
            InstallStageInputSlot::RedirectConfig,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: ResumeInterrupted missing RedirectConfig",
            InstallOperationKind::ResumeInterrupted,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(reinstall_missing_redirect),
            }),
            InstallStageInputSlot::RedirectConfig,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: StoreRootMigration missing StoreRootLayout",
            InstallOperationKind::StoreRootMigration,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(platform_only.clone()),
            }),
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: Repair missing PlatformContext",
            InstallOperationKind::Repair,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(BTreeMap::new()),
            }),
            InstallStageInputSlot::PlatformContext,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: Repair missing RepairRequest",
            InstallOperationKind::Repair,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(platform_only.clone()),
            }),
            InstallStageInputSlot::RepairRequest,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: Repair Binaries missing ArtifactBundle",
            InstallOperationKind::Repair,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(repair_binaries),
            }),
            InstallStageInputSlot::ArtifactBundle,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: Repair StorePermissions missing StoreRootLayout",
            InstallOperationKind::Repair,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(repair_store_perms),
            }),
            InstallStageInputSlot::StoreRootLayout,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: Repair AdapterComposition missing CompositionPlan",
            InstallOperationKind::Repair,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(repair_adapter_comp),
            }),
            InstallStageInputSlot::CompositionPlan,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: SignedAtomicUpdate missing UpdateManifest",
            InstallOperationKind::SignedAtomicUpdate,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(update_missing_manifest),
            }),
            InstallStageInputSlot::UpdateManifest,
        ),
        (
            "BRANCH-ACCEPT-MISSING-REQUIRED-INPUT-SLOT: StatePreservingUninstall missing UninstallRequest",
            InstallOperationKind::StatePreservingUninstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(platform_only),
            }),
            InstallStageInputSlot::UninstallRequest,
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        InstallOperationKind,
        InstallStageInputSlot,
        InstallStageCompositionRefusal,
    )> = cases
        .into_iter()
        .map(|(case_name, operation, input_forms, expected_slot)| {
            let plan = build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    stage_params: Some(build_install_stage_plan_params(
                        InstallStagePlanParamsOverrides {
                            operation: Some(operation),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let refusal = admit_install_stage_composition(&declaration, plan, input_forms)
                .expect_err(case_name);
            (case_name, operation, expected_slot, refusal)
        })
        .collect();

    // Assert
    for (case_name, operation, expected_slot, refusal) in results {
        assert_eq!(
            refusal,
            InstallStageCompositionRefusal::MissingRequiredInputSlot {
                operation,
                slot: expected_slot,
            },
            "{case_name}"
        );
    }
} // refuses_missing_required_input_slots_across_all_operations_and_repair_components

/// Covers: SI-14, SI-15, SI-16, SI-17, SI-18, IC-05, BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT
/// Contract: admit_install_stage_composition refuses any supplied input slot outside required ∪ optional for the operation and operating mode.
/// Arrange: valid minimal input maps for CleanInstall, IdempotentReinstall, StoreRootMigration, Repair, SignedAtomicUpdate, and StatePreservingUninstall each augmented with one extraneous slot.
/// Act: invoke admit_install_stage_composition on each case.
/// Assert: each returns Err(UnexpectedInputSlot { operation, slot }) matching the extraneous slot.
#[test]
fn refuses_unexpected_input_slots_across_operations() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());

    let mut clean_extra = build_install_stage_input_forms(Default::default()).slots;
    clean_extra.insert(
        InstallStageInputSlot::UpdateManifest,
        InstallStageInputSlotForm::UpdateManifest(build_update_form_descriptor(Default::default())),
    );

    let migration_extra = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::StoreRootLayout,
            InstallStageInputSlotForm::StoreRootLayout(build_store_root_isolation_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
                Default::default(),
            )),
        ),
    ]);

    let repair_extra = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::RepairRequest,
            InstallStageInputSlotForm::RepairRequest(build_repair_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::UninstallRequest,
            InstallStageInputSlotForm::UninstallRequest(build_uninstall_request_form_descriptor(
                Default::default(),
            )),
        ),
    ]);

    let update_extra = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::CompositionPlan,
            InstallStageInputSlotForm::CompositionPlan(build_install_composition_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::UpdateManifest,
            InstallStageInputSlotForm::UpdateManifest(build_update_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::OnboardingSecret,
            InstallStageInputSlotForm::OnboardingSecret(build_onboarding_secret_form_descriptor(
                Default::default(),
            )),
        ),
    ]);

    let uninstall_extra = BTreeMap::from([
        (
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::UninstallRequest,
            InstallStageInputSlotForm::UninstallRequest(build_uninstall_request_form_descriptor(
                Default::default(),
            )),
        ),
        (
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
                Default::default(),
            )),
        ),
    ]);

    let mut reinstall_extra = build_install_stage_input_forms(Default::default()).slots;
    reinstall_extra.remove(&InstallStageInputSlot::OnboardingSecret);
    reinstall_extra.insert(
        InstallStageInputSlot::UpdateManifest,
        InstallStageInputSlotForm::UpdateManifest(build_update_form_descriptor(Default::default())),
    );

    let cases = [
        (
            "BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT: CleanInstall extraneous UpdateManifest",
            InstallOperationKind::CleanInstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(clean_extra),
            }),
            InstallStageInputSlot::UpdateManifest,
        ),
        (
            "BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT: IdempotentReinstall extraneous UpdateManifest",
            InstallOperationKind::IdempotentReinstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(reinstall_extra),
            }),
            InstallStageInputSlot::UpdateManifest,
        ),
        (
            "BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT: StoreRootMigration extraneous ArtifactBundle",
            InstallOperationKind::StoreRootMigration,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(migration_extra),
            }),
            InstallStageInputSlot::ArtifactBundle,
        ),
        (
            "BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT: Repair extraneous UninstallRequest",
            InstallOperationKind::Repair,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(repair_extra),
            }),
            InstallStageInputSlot::UninstallRequest,
        ),
        (
            "BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT: SignedAtomicUpdate extraneous OnboardingSecret",
            InstallOperationKind::SignedAtomicUpdate,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(update_extra),
            }),
            InstallStageInputSlot::OnboardingSecret,
        ),
        (
            "BRANCH-ACCEPT-UNEXPECTED-INPUT-SLOT: StatePreservingUninstall extraneous ArtifactBundle",
            InstallOperationKind::StatePreservingUninstall,
            build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(uninstall_extra),
            }),
            InstallStageInputSlot::ArtifactBundle,
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        InstallOperationKind,
        InstallStageInputSlot,
        InstallStageCompositionRefusal,
    )> = cases
        .into_iter()
        .map(|(case_name, operation, input_forms, unexpected_slot)| {
            let plan = build_install_stage_acceptance_plan_params(
                InstallStageAcceptancePlanParamsOverrides {
                    stage_params: Some(build_install_stage_plan_params(
                        InstallStagePlanParamsOverrides {
                            operation: Some(operation),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let refusal = admit_install_stage_composition(&declaration, plan, input_forms)
                .expect_err(case_name);
            (case_name, operation, unexpected_slot, refusal)
        })
        .collect();

    // Assert
    for (case_name, operation, unexpected_slot, refusal) in results {
        assert_eq!(
            refusal,
            InstallStageCompositionRefusal::UnexpectedInputSlot {
                operation,
                slot: unexpected_slot,
            },
            "{case_name}"
        );
    }
} // refuses_unexpected_input_slots_across_operations
