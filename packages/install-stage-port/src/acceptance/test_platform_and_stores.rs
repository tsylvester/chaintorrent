//! Unit tests for platform/artifact/update verification, six-store-root completeness/non-coincidence, IPC isolation, and unprivileged service permission scope checks in [`super`].

use std::collections::BTreeMap;

use crate::declaration::{
    ArtifactSignatureScheme, InstallOperationKind, InstallStageInputSlot,
    InstallStagePlanParamsOverrides, InstallStoreRootKind, ServiceFacilityKind,
    StorePermissionScope, StoreRootLayoutFormDescriptorOverrides, TargetCpuArchitecture,
    TargetOperatingSystem, UpdateFormDescriptorOverrides,
    build_install_composition_form_descriptor, build_install_stage_member_declaration,
    build_install_stage_plan_params, build_platform_target_form_descriptor,
    build_store_root_layout_form_descriptor, build_update_form_descriptor,
};

use super::{
    ArtifactBundleFormDescriptorOverrides, InstallStageAcceptancePlanParamsOverrides,
    InstallStageCompositionRefusal, InstallStageInputFormsOverrides, InstallStageInputSlotForm,
    StoreRootIsolationFormDescriptorOverrides, admit_install_stage_composition,
    build_artifact_bundle_form_descriptor, build_install_stage_acceptance_plan_params,
    build_install_stage_input_forms, build_store_root_isolation_form_descriptor,
};

/// Covers: SI-03, SI-04, IC-02, BRANCH-ACCEPT-ARTIFACT-PLATFORM-MISMATCH, BRANCH-ACCEPT-ARTIFACT-VERIFIER-MISMATCH
/// Contract: admit_install_stage_composition refuses wrong-OS or wrong-architecture ArtifactBundle with ArtifactPlatformMismatch and wrong ArtifactSignatureScheme with ArtifactVerifierMismatch.
/// Arrange: default Linux/X86_64/Sigstore PlatformContext paired with MacOs/X86_64, Linux/Aarch64, and Linux/X86_64/Authenticode artifact bundles.
/// Act: invoke admit_install_stage_composition for each mismatch.
/// Assert: OS/arch mismatches return ArtifactPlatformMismatch and verifier mismatch returns ArtifactVerifierMismatch.
#[test]
fn refuses_artifact_platform_and_verifier_mismatches() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params = build_install_stage_acceptance_plan_params(Default::default());

    let mut wrong_os_slots = build_install_stage_input_forms(Default::default()).slots;
    wrong_os_slots.insert(
        InstallStageInputSlot::ArtifactBundle,
        InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
            ArtifactBundleFormDescriptorOverrides {
                operating_system: Some(TargetOperatingSystem::MacOs),
                ..Default::default()
            },
        )),
    );

    let mut wrong_arch_slots = build_install_stage_input_forms(Default::default()).slots;
    wrong_arch_slots.insert(
        InstallStageInputSlot::ArtifactBundle,
        InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
            ArtifactBundleFormDescriptorOverrides {
                architecture: Some(TargetCpuArchitecture::Aarch64),
                ..Default::default()
            },
        )),
    );

    let mut wrong_verifier_slots = build_install_stage_input_forms(Default::default()).slots;
    wrong_verifier_slots.insert(
        InstallStageInputSlot::ArtifactBundle,
        InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
            ArtifactBundleFormDescriptorOverrides {
                artifact_verifier: Some(ArtifactSignatureScheme::Authenticode),
                ..Default::default()
            },
        )),
    );

    // Act
    let os_refusal = admit_install_stage_composition(
        &declaration,
        plan_params.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(wrong_os_slots),
        }),
    )
    .expect_err("wrong OS artifact must be refused");
    let arch_refusal = admit_install_stage_composition(
        &declaration,
        plan_params.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(wrong_arch_slots),
        }),
    )
    .expect_err("wrong architecture artifact must be refused");
    let verifier_refusal = admit_install_stage_composition(
        &declaration,
        plan_params,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(wrong_verifier_slots),
        }),
    )
    .expect_err("wrong verifier artifact must be refused");

    // Assert
    assert_eq!(
        os_refusal,
        InstallStageCompositionRefusal::ArtifactPlatformMismatch {
            expected_operating_system: TargetOperatingSystem::Linux,
            actual_operating_system: TargetOperatingSystem::MacOs,
            expected_architecture: TargetCpuArchitecture::X86_64,
            actual_architecture: TargetCpuArchitecture::X86_64,
        }
    );
    assert_eq!(
        arch_refusal,
        InstallStageCompositionRefusal::ArtifactPlatformMismatch {
            expected_operating_system: TargetOperatingSystem::Linux,
            actual_operating_system: TargetOperatingSystem::Linux,
            expected_architecture: TargetCpuArchitecture::X86_64,
            actual_architecture: TargetCpuArchitecture::Aarch64,
        }
    );
    assert_eq!(
        verifier_refusal,
        InstallStageCompositionRefusal::ArtifactVerifierMismatch {
            expected_verifier: ArtifactSignatureScheme::Sigstore,
            actual_verifier: ArtifactSignatureScheme::Authenticode,
        }
    );
} // refuses_artifact_platform_and_verifier_mismatches

/// Covers: SI-04, SI-17, IC-02, BRANCH-ACCEPT-UPDATE-VERIFIER-MISMATCH
/// Contract: admit_install_stage_composition refuses a SignedAtomicUpdate whose UpdateManifest verifier disagrees with PlatformContext.
/// Arrange: SignedAtomicUpdate with Linux/Sigstore PlatformContext and ArtifactBundle paired with an AppleNotarization UpdateManifest.
/// Act: invoke admit_install_stage_composition.
/// Assert: returns Err(UpdateArtifactVerifierMismatch { platform_verifier: Sigstore, update_verifier: AppleNotarization }).
#[test]
fn refuses_update_manifest_verifier_mismatch() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::SignedAtomicUpdate),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let slots = BTreeMap::from([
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
                UpdateFormDescriptorOverrides {
                    artifact_verifier: Some(ArtifactSignatureScheme::AppleNotarization),
                    ..Default::default()
                },
            )),
        ),
    ]);

    // Act
    let refusal = admit_install_stage_composition(
        &declaration,
        plan_params,
        build_install_stage_input_forms(InstallStageInputFormsOverrides { slots: Some(slots) }),
    )
    .expect_err("mismatched update verifier must be refused");

    // Assert
    assert_eq!(
        refusal,
        InstallStageCompositionRefusal::UpdateArtifactVerifierMismatch {
            platform_verifier: ArtifactSignatureScheme::Sigstore,
            update_verifier: ArtifactSignatureScheme::AppleNotarization,
        }
    );
} // refuses_update_manifest_verifier_mismatch

/// Covers: SI-05, SI-06, SI-14, IC-03, IC-07, BRANCH-ACCEPT-STORE-ROOT-ASSIGNMENT-INCOMPLETE, BRANCH-ACCEPT-COINCIDENT-STORE-ROOTS, BRANCH-ACCEPT-IPC-COINCIDES-WITH-STORE-ROOT, BRANCH-ACCEPT-UNPRIVILEGED-SERVICE-PERMISSION-SCOPE
/// Contract: admit_install_stage_composition refuses incomplete root assignments, coincident store roots, non-isolated IPC endpoints, and ServicePrincipalScoped store or IPC permissions under unprivileged services.
/// Arrange: five StoreRootMigration inputs isolating missing DurableJob, coincident PlaintextCas/OwnedCiphertext, non-isolated IPC, ServicePrincipalScoped root scope, and ServicePrincipalScoped IPC scope under SystemdUser.
/// Act: invoke admit_install_stage_composition on each layout.
/// Assert: each returns its exact refusal variant with canonical fields.
#[test]
fn refuses_incomplete_coincident_non_isolated_and_over_scoped_store_root_layouts() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let plan_params =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::StoreRootMigration),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let mut missing_assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|r| (r, r))
            .collect();
    missing_assignments.remove(&InstallStoreRootKind::DurableJob);

    let mut coincident_assignments: BTreeMap<InstallStoreRootKind, InstallStoreRootKind> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|r| (r, r))
            .collect();
    coincident_assignments.insert(
        InstallStoreRootKind::OwnedCiphertext,
        InstallStoreRootKind::PlaintextCas,
    );

    let mut root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope> =
        InstallStoreRootKind::ALL
            .into_iter()
            .map(|r| (r, StorePermissionScope::CurrentPrincipalOnly))
            .collect();
    root_scopes.insert(
        InstallStoreRootKind::Configuration,
        StorePermissionScope::ServicePrincipalScoped,
    );

    let cases = [
        (
            "BRANCH-ACCEPT-STORE-ROOT-ASSIGNMENT-INCOMPLETE: missing DurableJob",
            build_store_root_isolation_form_descriptor(StoreRootIsolationFormDescriptorOverrides {
                root_target_assignments: Some(missing_assignments),
                ..Default::default()
            }),
            InstallStageCompositionRefusal::StoreRootAssignmentIncomplete {
                missing_root: InstallStoreRootKind::DurableJob,
            },
        ),
        (
            "BRANCH-ACCEPT-COINCIDENT-STORE-ROOTS: PlaintextCas and OwnedCiphertext collide",
            build_store_root_isolation_form_descriptor(StoreRootIsolationFormDescriptorOverrides {
                root_target_assignments: Some(coincident_assignments),
                ..Default::default()
            }),
            InstallStageCompositionRefusal::CoincidentStoreRoots {
                first_root: InstallStoreRootKind::PlaintextCas,
                second_root: InstallStoreRootKind::OwnedCiphertext,
                shared_partition: InstallStoreRootKind::PlaintextCas,
            },
        ),
        (
            "BRANCH-ACCEPT-IPC-COINCIDES-WITH-STORE-ROOT: non-isolated IPC",
            build_store_root_isolation_form_descriptor(StoreRootIsolationFormDescriptorOverrides {
                ipc_isolated_from_store_roots: Some(false),
                ..Default::default()
            }),
            InstallStageCompositionRefusal::IpcEndpointCoincidesWithStoreRoot,
        ),
        (
            "BRANCH-ACCEPT-UNPRIVILEGED-SERVICE-PERMISSION-SCOPE: ServicePrincipalScoped root scope",
            build_store_root_isolation_form_descriptor(StoreRootIsolationFormDescriptorOverrides {
                layout: Some(build_store_root_layout_form_descriptor(
                    StoreRootLayoutFormDescriptorOverrides {
                        root_scopes: Some(root_scopes),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope {
                service_facility: ServiceFacilityKind::SystemdUser,
                offending_scope: StorePermissionScope::ServicePrincipalScoped,
            },
        ),
        (
            "BRANCH-ACCEPT-UNPRIVILEGED-SERVICE-PERMISSION-SCOPE: ServicePrincipalScoped IPC scope",
            build_store_root_isolation_form_descriptor(StoreRootIsolationFormDescriptorOverrides {
                layout: Some(build_store_root_layout_form_descriptor(
                    StoreRootLayoutFormDescriptorOverrides {
                        ipc_endpoint_scope: Some(StorePermissionScope::ServicePrincipalScoped),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            InstallStageCompositionRefusal::UnprivilegedServiceRequiresCurrentPrincipalScope {
                service_facility: ServiceFacilityKind::SystemdUser,
                offending_scope: StorePermissionScope::ServicePrincipalScoped,
            },
        ),
    ];

    // Act
    let results: Vec<(
        &str,
        InstallStageCompositionRefusal,
        InstallStageCompositionRefusal,
    )> = cases
        .into_iter()
        .map(|(case_name, isolation, expected)| {
            let input_forms = build_install_stage_input_forms(InstallStageInputFormsOverrides {
                slots: Some(BTreeMap::from([
                    (
                        InstallStageInputSlot::PlatformContext,
                        InstallStageInputSlotForm::PlatformContext(
                            build_platform_target_form_descriptor(Default::default()),
                        ),
                    ),
                    (
                        InstallStageInputSlot::StoreRootLayout,
                        InstallStageInputSlotForm::StoreRootLayout(isolation),
                    ),
                ])),
            });
            let actual =
                admit_install_stage_composition(&declaration, plan_params.clone(), input_forms)
                    .expect_err(case_name);
            (case_name, actual, expected)
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in results {
        assert_eq!(actual, expected, "{case_name}");
    }
} // refuses_incomplete_coincident_non_isolated_and_over_scoped_store_root_layouts
