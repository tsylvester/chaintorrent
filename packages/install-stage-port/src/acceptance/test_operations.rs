//! Unit tests verifying admitted output forms, receipt projections, single-use tracking, and filtered output inheritance across all seven install-stage lifecycle operations in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};

use crate::declaration::{
    ArtifactSignatureScheme, FirstRunClosureDisclosure, HealthProbeBasis,
    HealthReportFormDescriptor, IdentityOnboardingMode, InstallCheckpointKind,
    InstallConsentFormDescriptorOverrides, InstallConsentItem, InstallControlSurface,
    InstallHealthState, InstallOperatingMode, InstallOperationKind,
    InstallStageCrashRepetitionBehavior, InstallStageFinalityMode, InstallStageInputSlot,
    InstallStageMemberDeclarationOverrides, InstallStageOutputInheritance, InstallStageOutputSlot,
    InstallStagePlanParamsOverrides, OnboardingEntrySurface, PlatformTargetFormDescriptorOverrides,
    RedirectConsentDecision, RedirectFormDescriptor, RepairComponentKind,
    RepairFormDescriptorOverrides, ServiceFacilityKind, StorePermissionScope,
    StoreRootLayoutFormDescriptorOverrides, SwarmClientProvisioningMode, TargetCpuArchitecture,
    TargetOperatingSystem, UninstallPreservationPolicy, UpdateFormDescriptorOverrides,
    UpdateSchemaTransitionKind, build_install_composition_form_descriptor,
    build_install_consent_form_descriptor, build_install_stage_member_declaration,
    build_install_stage_plan_params, build_platform_target_form_descriptor,
    build_repair_form_descriptor, build_store_root_layout_form_descriptor,
    build_update_form_descriptor,
};

use super::{
    ArtifactBundleFormDescriptorOverrides, CheckpointLedgerReceiptFormDescriptor,
    InstallReceiptFormDescriptorOverrides, InstallStageAcceptancePlanParamsOverrides,
    InstallStageFinalityOrderingContextOverrides, InstallStageInputFormsOverrides,
    InstallStageInputSlotForm, InstallStageOutputSlotForm, RedirectBackupReceiptFormDescriptor,
    StoreRootIsolationFormDescriptorOverrides, UninstallRequestFormDescriptorOverrides,
    admit_install_stage_composition, build_artifact_bundle_form_descriptor,
    build_install_receipt_form_descriptor, build_install_stage_acceptance_plan_params,
    build_install_stage_finality_ordering_context, build_install_stage_input_forms,
    build_store_root_isolation_form_descriptor, build_uninstall_request_form_descriptor,
};

/// Covers: SI-01, SI-06, SI-09, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-20, IC-01, IC-03, IC-05, IC-06, IC-07, IC-08, BRANCH-ACCEPT-ADMITTED
/// Contract: admit_install_stage_composition admits CacheOnly CleanInstall, Resumable IdempotentReinstall, StoreRootMigration, Repair, SignedAtomicUpdate, and default vs explicit-removal StatePreservingUninstall with exact operation-specific outputs and filtered inheritance.
/// Arrange: valid fixtures for CacheOnly CleanInstall (VsCodeExtension + elevated WindowsService), Resumable IdempotentReinstall (declined redirect), StoreRootMigration, Repair (ConfigurationRegistry only), SignedAtomicUpdate (ForwardAdditiveMigration), and StatePreservingUninstall (default and ExplicitRemoveAllUserState).
/// Act: invoke admit_install_stage_composition on each fixture.
/// Assert: each returns Ok with exact preserves_existing_user_state, optional receipts, checkpoints, single-use fields, and filtered output_inheritance.
#[test]
fn admit_all_lifecycle_operations_computes_exact_outputs_and_filtered_inheritance() {
    // Arrange
    let full_decl = build_install_stage_member_declaration(Default::default());
    let resumable_decl =
        build_install_stage_member_declaration(InstallStageMemberDeclarationOverrides {
            admitted_operations: Some(BTreeSet::from([
                InstallOperationKind::IdempotentReinstall,
                InstallOperationKind::ResumeInterrupted,
                InstallOperationKind::Repair,
            ])),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            declares_idempotent_compensation: Some(false),
            declares_idempotent_finalizer: Some(false),
            can_refuse_after_admission: Some(false),
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        });

    let win_platform =
        build_platform_target_form_descriptor(PlatformTargetFormDescriptorOverrides {
            operating_system: Some(TargetOperatingSystem::Windows),
            architecture: Some(TargetCpuArchitecture::X86_64),
            service_facility: Some(ServiceFacilityKind::WindowsService),
            artifact_verifier: Some(ArtifactSignatureScheme::Authenticode),
        });
    let cache_only_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    entry_surface: Some(OnboardingEntrySurface::VsCodeExtension),
                    control_surface: Some(InstallControlSurface::VsCodeExtension),
                    operation: Some(InstallOperationKind::CleanInstall),
                    operating_mode: Some(InstallOperatingMode::CacheOnly),
                    swarm_provisioning: Some(
                        SwarmClientProvisioningMode::OptionalThirdPartyDelegated,
                    ),
                    identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let mut cache_only_slots = build_install_stage_input_forms(Default::default()).slots;
    cache_only_slots.remove(&InstallStageInputSlot::OnboardingSecret);
    cache_only_slots.insert(
        InstallStageInputSlot::PlatformContext,
        InstallStageInputSlotForm::PlatformContext(win_platform),
    );
    cache_only_slots.insert(
        InstallStageInputSlot::ArtifactBundle,
        InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
            ArtifactBundleFormDescriptorOverrides {
                operating_system: Some(TargetOperatingSystem::Windows),
                architecture: Some(TargetCpuArchitecture::X86_64),
                artifact_verifier: Some(ArtifactSignatureScheme::Authenticode),
            },
        )),
    );
    cache_only_slots.insert(
        InstallStageInputSlot::StoreRootLayout,
        InstallStageInputSlotForm::StoreRootLayout(build_store_root_isolation_form_descriptor(
            StoreRootIsolationFormDescriptorOverrides {
                layout: Some(build_store_root_layout_form_descriptor(
                    StoreRootLayoutFormDescriptorOverrides {
                        ipc_endpoint_scope: Some(StorePermissionScope::ServicePrincipalScoped),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
    );
    cache_only_slots.insert(
        InstallStageInputSlot::ConsentRecord,
        InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
            InstallConsentFormDescriptorOverrides {
                operating_mode: Some(InstallOperatingMode::CacheOnly),
                item_decisions: Some(BTreeMap::from([(
                    InstallConsentItem::PackageManagerRedirect,
                    RedirectConsentDecision::Declined,
                )])),
                closure_disclosure: Some(FirstRunClosureDisclosure::NotApplicableCacheOnly),
            },
        )),
    );
    cache_only_slots.insert(
        InstallStageInputSlot::RedirectConfig,
        InstallStageInputSlotForm::RedirectConfig(RedirectFormDescriptor::DeclinedNoMutation),
    );

    let reinstall_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::IdempotentReinstall),
                    finality_mode: Some(InstallStageFinalityMode::Resumable),
                    idempotency_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
                    ..Default::default()
                },
            )),
            finality_ordering: Some(build_install_stage_finality_ordering_context(
                InstallStageFinalityOrderingContextOverrides {
                    finalizer_wired_in_plan: Some(false),
                    compensation_wired_in_plan: Some(false),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let mut reinstall_slots = build_install_stage_input_forms(Default::default()).slots;
    reinstall_slots.remove(&InstallStageInputSlot::OnboardingSecret);
    reinstall_slots.insert(
        InstallStageInputSlot::ConsentRecord,
        InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
            Default::default(),
        )),
    );
    reinstall_slots.insert(
        InstallStageInputSlot::RedirectConfig,
        InstallStageInputSlotForm::RedirectConfig(RedirectFormDescriptor::DeclinedNoMutation),
    );

    let migration_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::StoreRootMigration),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let migration_slots = BTreeMap::from([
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
    ]);

    let repair_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    control_surface: Some(InstallControlSurface::DesktopTauri),
                    operation: Some(InstallOperationKind::Repair),
                    finality_mode: Some(InstallStageFinalityMode::Resumable),
                    ..Default::default()
                },
            )),
            finality_ordering: Some(build_install_stage_finality_ordering_context(
                InstallStageFinalityOrderingContextOverrides {
                    finalizer_wired_in_plan: Some(false),
                    compensation_wired_in_plan: Some(false),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let repair_slots = BTreeMap::from([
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
                        RepairComponentKind::ConfigurationRegistry,
                    ])),
                    invoking_surface: Some(InstallControlSurface::DesktopTauri),
                },
            )),
        ),
    ]);

    let update_plan =
        build_install_stage_acceptance_plan_params(InstallStageAcceptancePlanParamsOverrides {
            stage_params: Some(build_install_stage_plan_params(
                InstallStagePlanParamsOverrides {
                    operation: Some(InstallOperationKind::SignedAtomicUpdate),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let update_slots = BTreeMap::from([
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
                    schema_transition: Some(UpdateSchemaTransitionKind::ForwardAdditiveMigration),
                    from_config_version: Some(1),
                    to_config_version: Some(2),
                    ..Default::default()
                },
            )),
        ),
    ]);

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
    let default_uninstall_slots = BTreeMap::from([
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
    ]);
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

    // Act
    let cache_only_out = admit_install_stage_composition(
        &full_decl,
        cache_only_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(cache_only_slots),
        }),
    )
    .expect("CacheOnly CleanInstall with elevated WindowsService must admit");
    let reinstall_out = admit_install_stage_composition(
        &resumable_decl,
        reinstall_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(reinstall_slots),
        }),
    )
    .expect("Resumable IdempotentReinstall with declined redirect must admit");
    let migration_out = admit_install_stage_composition(
        &full_decl,
        migration_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(migration_slots),
        }),
    )
    .expect("StoreRootMigration must admit");
    let repair_out = admit_install_stage_composition(
        &resumable_decl,
        repair_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(repair_slots),
        }),
    )
    .expect("Resumable ConfigurationRegistry Repair must admit");
    let update_out = admit_install_stage_composition(
        &full_decl,
        update_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(update_slots),
        }),
    )
    .expect("SignedAtomicUpdate must admit");
    let default_uninstall_out = admit_install_stage_composition(
        &full_decl,
        uninstall_plan.clone(),
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(default_uninstall_slots),
        }),
    )
    .expect("default StatePreservingUninstall must admit");
    let destructive_uninstall_out = admit_install_stage_composition(
        &full_decl,
        uninstall_plan,
        build_install_stage_input_forms(InstallStageInputFormsOverrides {
            slots: Some(destructive_uninstall_slots),
        }),
    )
    .expect("confirmed ExplicitRemoveAllUserState uninstall must admit");

    // Assert
    assert!(cache_only_out.consumed_single_use_input_slots.is_empty());
    assert_eq!(cache_only_out.single_use_commit_mode, None);
    assert!(
        !cache_only_out
            .output_slots
            .contains_key(&InstallStageOutputSlot::RedirectBackupReceipt)
    );
    assert_eq!(
        cache_only_out.output_inheritance,
        BTreeSet::from([InstallStageOutputInheritance {
            output_slot: InstallStageOutputSlot::CompositionStatementReceipt,
            inherited_from_input_slot: InstallStageInputSlot::CompositionPlan,
        }])
    );

    assert_eq!(
        reinstall_out
            .output_slots
            .get(&InstallStageOutputSlot::InstallReceipt),
        Some(&InstallStageOutputSlotForm::InstallReceipt(
            build_install_receipt_form_descriptor(InstallReceiptFormDescriptorOverrides {
                operation: Some(InstallOperationKind::IdempotentReinstall),
                preserves_existing_user_state: Some(true),
                ..Default::default()
            })
        ))
    );
    assert_eq!(
        reinstall_out.idempotency_scope,
        ExecutionIdempotencyScopeKind::InnerFamilyCall
    );

    assert_eq!(
        migration_out
            .output_slots
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            InstallStageOutputSlot::InstallReceipt,
            InstallStageOutputSlot::StoreMigrationReceipt,
            InstallStageOutputSlot::HealthReport,
            InstallStageOutputSlot::CheckpointLedgerReceipt,
        ])
    );
    assert!(migration_out.output_inheritance.is_empty());

    assert_eq!(
        repair_out
            .output_slots
            .get(&InstallStageOutputSlot::HealthReport),
        Some(&InstallStageOutputSlotForm::HealthReport(
            HealthReportFormDescriptor {
                health_state: InstallHealthState::Ready,
                probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
                control_surface: InstallControlSurface::DesktopTauri,
            }
        ))
    );
    assert_eq!(
        repair_out
            .output_slots
            .get(&InstallStageOutputSlot::CheckpointLedgerReceipt),
        Some(&InstallStageOutputSlotForm::CheckpointLedgerReceipt(
            CheckpointLedgerReceiptFormDescriptor {
                operation: InstallOperationKind::Repair,
                finality_mode: InstallStageFinalityMode::Resumable,
                crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
                outcome_record_version: SettlementOutcomeRecordVersion::V1,
                idempotency_scope: ExecutionIdempotencyScopeKind::StageExecution,
                required_checkpoints: BTreeSet::from([
                    InstallCheckpointKind::PlatformDetected,
                    InstallCheckpointKind::HealthVerified,
                ]),
            }
        ))
    );

    assert_eq!(
        update_out
            .output_slots
            .get(&InstallStageOutputSlot::InstallReceipt),
        Some(&InstallStageOutputSlotForm::InstallReceipt(
            build_install_receipt_form_descriptor(InstallReceiptFormDescriptorOverrides {
                operation: Some(InstallOperationKind::SignedAtomicUpdate),
                preserves_existing_user_state: Some(true),
                update_schema_transition: Some(Some(
                    UpdateSchemaTransitionKind::ForwardAdditiveMigration
                )),
                ..Default::default()
            })
        ))
    );

    assert!(
        !default_uninstall_out
            .output_slots
            .contains_key(&InstallStageOutputSlot::HealthReport)
    );
    assert_eq!(
        default_uninstall_out
            .output_slots
            .get(&InstallStageOutputSlot::RedirectBackupReceipt),
        Some(&InstallStageOutputSlotForm::RedirectBackupReceipt(
            RedirectBackupReceiptFormDescriptor {
                redirect_form: None,
                backup_snapshot_required: true,
            }
        ))
    );
    assert_eq!(
        default_uninstall_out
            .output_slots
            .get(&InstallStageOutputSlot::InstallReceipt),
        Some(&InstallStageOutputSlotForm::InstallReceipt(
            build_install_receipt_form_descriptor(InstallReceiptFormDescriptorOverrides {
                operation: Some(InstallOperationKind::StatePreservingUninstall),
                preserves_existing_user_state: Some(true),
                uninstall_policy: Some(Some(UninstallPreservationPolicy::PreserveUserStateDefault)),
                ..Default::default()
            })
        ))
    );
    assert_eq!(
        destructive_uninstall_out
            .output_slots
            .get(&InstallStageOutputSlot::InstallReceipt),
        Some(&InstallStageOutputSlotForm::InstallReceipt(
            build_install_receipt_form_descriptor(InstallReceiptFormDescriptorOverrides {
                operation: Some(InstallOperationKind::StatePreservingUninstall),
                preserves_existing_user_state: Some(false),
                uninstall_policy: Some(Some(
                    UninstallPreservationPolicy::ExplicitRemoveAllUserState
                )),
                ..Default::default()
            })
        ))
    );
} // admit_all_lifecycle_operations_computes_exact_outputs_and_filtered_inheritance
