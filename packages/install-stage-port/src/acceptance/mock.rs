//! Reusable `test-support` owned-object `<Type>Overrides`, `build_<type>` builders, and production-typed standalone function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    ArtifactSignatureScheme, HealthReportFormDescriptorOverrides, IdentityOnboardingMode,
    InstallConsentFormDescriptorOverrides, InstallConsentItem, InstallControlSurface,
    InstallOperatingMode, InstallOperationKind, InstallStageCrashRepetitionBehavior,
    InstallStageFinalityMode, InstallStageIdentifier, InstallStageInnerFamilyKind,
    InstallStageInputSlot, InstallStageMemberDeclaration, InstallStageOutputInheritance,
    InstallStageOutputInheritanceOverrides, InstallStageOutputSlot, InstallStagePlanParams,
    InstallStagePlanParamsOverrides, InstallStoreRootKind, OnboardingEntrySurface,
    OnboardingSecretFormDescriptorOverrides, PlatformTargetFormDescriptorOverrides,
    RedirectConsentDecision, StoreRootLayoutFormDescriptor, StoreRootLayoutFormDescriptorOverrides,
    SwarmClientProvisioningMode, TargetCpuArchitecture, TargetOperatingSystem,
    UninstallPreservationPolicy, build_health_report_form_descriptor,
    build_install_composition_form_descriptor, build_install_consent_form_descriptor,
    build_install_stage_output_inheritance, build_install_stage_plan_params,
    build_onboarding_secret_form_descriptor, build_platform_target_form_descriptor,
    build_store_root_layout_form_descriptor,
};

use super::interface::{
    ArtifactBundleFormDescriptor, InstallStageAcceptancePlanParams, InstallStageAcceptanceReturn,
    InstallStageFinalityOrderingContext, InstallStageInputForms, InstallStageInputSlotForm,
    InstallStageOutputForms, InstallStageOutputSlotForm, StoreRootIsolationFormDescriptor,
    UninstallRequestFormDescriptor,
};
use super::mock_receipts::default_accepted_redirect_form;
pub use super::mock_receipts::{
    CheckpointLedgerReceiptFormDescriptorOverrides, InstallReceiptFormDescriptorOverrides,
    RedirectBackupReceiptFormDescriptorOverrides, StoreMigrationReceiptFormDescriptorOverrides,
    build_checkpoint_ledger_receipt_form_descriptor, build_install_receipt_form_descriptor,
    build_redirect_backup_receipt_form_descriptor, build_store_migration_receipt_form_descriptor,
};

fn default_full_networked_consent_items() -> BTreeMap<InstallConsentItem, RedirectConsentDecision> {
    let mut items = BTreeMap::new();
    items.insert(
        InstallConsentItem::OsPermissionOrFirewall,
        RedirectConsentDecision::Accepted,
    );
    items.insert(
        InstallConsentItem::PackageManagerRedirect,
        RedirectConsentDecision::Accepted,
    );
    items.insert(
        InstallConsentItem::AutomaticGrantRequests,
        RedirectConsentDecision::Accepted,
    );
    items.insert(
        InstallConsentItem::CiphertextPrefetch,
        RedirectConsentDecision::Declined,
    );
    items.insert(
        InstallConsentItem::CustodyUserPresence,
        RedirectConsentDecision::Accepted,
    );
    items.insert(
        InstallConsentItem::RecoveryConfirmation,
        RedirectConsentDecision::Accepted,
    );
    items
}

/// Optional field overrides for [`build_artifact_bundle_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactBundleFormDescriptorOverrides {
    /// Optional replacement target operating system.
    pub operating_system: Option<TargetOperatingSystem>,
    /// Optional replacement target CPU architecture.
    pub architecture: Option<TargetCpuArchitecture>,
    /// Optional replacement artifact signature verifier.
    pub artifact_verifier: Option<ArtifactSignatureScheme>,
}

/// Builds a valid [`ArtifactBundleFormDescriptor`] (`Linux`, `X86_64`, `Sigstore`).
#[must_use]
pub fn build_artifact_bundle_form_descriptor(
    overrides: ArtifactBundleFormDescriptorOverrides,
) -> ArtifactBundleFormDescriptor {
    ArtifactBundleFormDescriptor {
        operating_system: overrides
            .operating_system
            .unwrap_or(TargetOperatingSystem::Linux),
        architecture: overrides
            .architecture
            .unwrap_or(TargetCpuArchitecture::X86_64),
        artifact_verifier: overrides
            .artifact_verifier
            .unwrap_or(ArtifactSignatureScheme::Sigstore),
    }
}

/// Optional field overrides for [`build_store_root_isolation_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StoreRootIsolationFormDescriptorOverrides {
    /// Optional replacement validated six-store-root permission layout.
    pub layout: Option<StoreRootLayoutFormDescriptor>,
    /// Optional replacement physical partition assignment map.
    pub root_target_assignments: Option<BTreeMap<InstallStoreRootKind, InstallStoreRootKind>>,
    /// Optional replacement IPC isolation flag.
    pub ipc_isolated_from_store_roots: Option<bool>,
}

/// Builds a valid [`StoreRootIsolationFormDescriptor`] with six distinct non-coincident roots and isolated IPC.
#[must_use]
pub fn build_store_root_isolation_form_descriptor(
    overrides: StoreRootIsolationFormDescriptorOverrides,
) -> StoreRootIsolationFormDescriptor {
    StoreRootIsolationFormDescriptor {
        layout: overrides.layout.unwrap_or_else(|| {
            build_store_root_layout_form_descriptor(
                StoreRootLayoutFormDescriptorOverrides::default(),
            )
        }),
        root_target_assignments: overrides.root_target_assignments.unwrap_or_else(|| {
            InstallStoreRootKind::ALL
                .into_iter()
                .map(|root| (root, root))
                .collect()
        }),
        ipc_isolated_from_store_roots: overrides.ipc_isolated_from_store_roots.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_uninstall_request_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UninstallRequestFormDescriptorOverrides {
    /// Optional replacement uninstall preservation policy.
    pub preservation_policy: Option<UninstallPreservationPolicy>,
    /// Optional replacement explicit removal confirmation flag.
    pub explicit_removal_confirmed: Option<bool>,
}

/// Builds a valid [`UninstallRequestFormDescriptor`] (`PreserveUserStateDefault`, `explicit_removal_confirmed: false`).
#[must_use]
pub fn build_uninstall_request_form_descriptor(
    overrides: UninstallRequestFormDescriptorOverrides,
) -> UninstallRequestFormDescriptor {
    UninstallRequestFormDescriptor {
        preservation_policy: overrides
            .preservation_policy
            .unwrap_or(UninstallPreservationPolicy::PreserveUserStateDefault),
        explicit_removal_confirmed: overrides.explicit_removal_confirmed.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_install_stage_finality_ordering_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageFinalityOrderingContextOverrides {
    /// Optional replacement downstream/concurrent refusal-capable stage flag.
    pub has_downstream_or_concurrent_refusal_capable_stage: Option<bool>,
    /// Optional replacement upstream/concurrent non-compensable irreversible stage flag.
    pub has_non_compensable_upstream_or_concurrent_irreversible_stage: Option<bool>,
    /// Optional replacement finalizer wiring flag.
    pub finalizer_wired_in_plan: Option<bool>,
    /// Optional replacement compensation wiring flag.
    pub compensation_wired_in_plan: Option<bool>,
}

/// Builds a valid [`InstallStageFinalityOrderingContext`] for a wired `Compensable` install stage.
#[must_use]
pub fn build_install_stage_finality_ordering_context(
    overrides: InstallStageFinalityOrderingContextOverrides,
) -> InstallStageFinalityOrderingContext {
    InstallStageFinalityOrderingContext {
        has_downstream_or_concurrent_refusal_capable_stage: overrides
            .has_downstream_or_concurrent_refusal_capable_stage
            .unwrap_or(false),
        has_non_compensable_upstream_or_concurrent_irreversible_stage: overrides
            .has_non_compensable_upstream_or_concurrent_irreversible_stage
            .unwrap_or(false),
        finalizer_wired_in_plan: overrides.finalizer_wired_in_plan.unwrap_or(true),
        compensation_wired_in_plan: overrides.compensation_wired_in_plan.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_install_stage_acceptance_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageAcceptancePlanParamsOverrides {
    /// Optional replacement validated stage plan parameters.
    pub stage_params: Option<InstallStagePlanParams>,
    /// Optional replacement wired inner family collaborator set.
    pub wired_inner_families: Option<BTreeSet<InstallStageInnerFamilyKind>>,
    /// Optional replacement DAG finality-ordering context.
    pub finality_ordering: Option<InstallStageFinalityOrderingContext>,
}

/// Builds valid [`InstallStageAcceptancePlanParams`] aligned with default `InstallStageMemberDeclaration`.
#[must_use]
pub fn build_install_stage_acceptance_plan_params(
    overrides: InstallStageAcceptancePlanParamsOverrides,
) -> InstallStageAcceptancePlanParams {
    InstallStageAcceptancePlanParams {
        stage_params: overrides.stage_params.unwrap_or_else(|| {
            build_install_stage_plan_params(InstallStagePlanParamsOverrides::default())
        }),
        wired_inner_families: overrides
            .wired_inner_families
            .unwrap_or_else(|| InstallStageInnerFamilyKind::ALL.into_iter().collect()),
        finality_ordering: overrides.finality_ordering.unwrap_or_else(|| {
            build_install_stage_finality_ordering_context(
                InstallStageFinalityOrderingContextOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_install_stage_input_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageInputFormsOverrides {
    /// Optional replacement canonical map of input slots to closed input slot forms.
    pub slots: Option<BTreeMap<InstallStageInputSlot, InstallStageInputSlotForm>>,
}

/// Builds valid [`InstallStageInputForms`] aligned with default `CleanInstall` `FullNetworked` plan parameters.
#[must_use]
pub fn build_install_stage_input_forms(
    overrides: InstallStageInputFormsOverrides,
) -> InstallStageInputForms {
    InstallStageInputForms {
        slots: overrides.slots.unwrap_or_else(|| {
            let mut slots = BTreeMap::new();
            slots.insert(
                InstallStageInputSlot::PlatformContext,
                InstallStageInputSlotForm::PlatformContext(build_platform_target_form_descriptor(
                    PlatformTargetFormDescriptorOverrides::default(),
                )),
            );
            slots.insert(
                InstallStageInputSlot::ArtifactBundle,
                InstallStageInputSlotForm::ArtifactBundle(build_artifact_bundle_form_descriptor(
                    ArtifactBundleFormDescriptorOverrides::default(),
                )),
            );
            slots.insert(
                InstallStageInputSlot::StoreRootLayout,
                InstallStageInputSlotForm::StoreRootLayout(
                    build_store_root_isolation_form_descriptor(
                        StoreRootIsolationFormDescriptorOverrides::default(),
                    ),
                ),
            );
            slots.insert(
                InstallStageInputSlot::ConsentRecord,
                InstallStageInputSlotForm::ConsentRecord(build_install_consent_form_descriptor(
                    InstallConsentFormDescriptorOverrides {
                        item_decisions: Some(default_full_networked_consent_items()),
                        ..Default::default()
                    },
                )),
            );
            slots.insert(
                InstallStageInputSlot::RedirectConfig,
                InstallStageInputSlotForm::RedirectConfig(default_accepted_redirect_form()),
            );
            slots.insert(
                InstallStageInputSlot::CompositionPlan,
                InstallStageInputSlotForm::CompositionPlan(
                    build_install_composition_form_descriptor(Default::default()),
                ),
            );
            slots.insert(
                InstallStageInputSlot::OnboardingSecret,
                InstallStageInputSlotForm::OnboardingSecret(
                    build_onboarding_secret_form_descriptor(
                        OnboardingSecretFormDescriptorOverrides::default(),
                    ),
                ),
            );
            slots
        }),
    }
}

/// Optional field overrides for [`build_install_stage_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageOutputFormsOverrides {
    /// Optional replacement member identifier.
    pub member_id: Option<InstallStageIdentifier>,
    /// Optional replacement installation operation kind.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement onboarding entry surface.
    pub entry_surface: Option<OnboardingEntrySurface>,
    /// Optional replacement control surface.
    pub control_surface: Option<InstallControlSurface>,
    /// Optional replacement operating mode.
    pub operating_mode: Option<InstallOperatingMode>,
    /// Optional replacement swarm provisioning mode.
    pub swarm_provisioning: Option<SwarmClientProvisioningMode>,
    /// Optional replacement identity onboarding mode.
    pub identity_onboarding: Option<IdentityOnboardingMode>,
    /// Optional replacement stage finality mode.
    pub finality_mode: Option<InstallStageFinalityMode>,
    /// Optional replacement crash-repetition behavior.
    pub crash_repetition: Option<InstallStageCrashRepetitionBehavior>,
    /// Optional replacement settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement primary execution idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement consumed single-use input slot set.
    pub consumed_single_use_input_slots: Option<BTreeSet<InstallStageInputSlot>>,
    /// Optional replacement `Option<SingleUseCommitMode>` (`Some(None)` clears; `Some(Some(v))` sets).
    pub single_use_commit_mode: Option<Option<SingleUseCommitMode>>,
    /// Optional replacement output slot form map.
    pub output_slots: Option<BTreeMap<InstallStageOutputSlot, InstallStageOutputSlotForm>>,
    /// Optional replacement output slot custody mode map.
    pub output_custody_modes: Option<BTreeMap<InstallStageOutputSlot, OutputSlotCustodyMode>>,
    /// Optional replacement filtered output inheritance set.
    pub output_inheritance: Option<BTreeSet<InstallStageOutputInheritance>>,
}

/// Builds valid [`InstallStageOutputForms`] matching default `CleanInstall` `FullNetworked` admission.
#[must_use]
pub fn build_install_stage_output_forms(
    overrides: InstallStageOutputFormsOverrides,
) -> InstallStageOutputForms {
    let output_slots = overrides.output_slots.unwrap_or_else(|| {
        let mut slots = BTreeMap::new();
        slots.insert(
            InstallStageOutputSlot::InstallReceipt,
            InstallStageOutputSlotForm::InstallReceipt(build_install_receipt_form_descriptor(
                InstallReceiptFormDescriptorOverrides::default(),
            )),
        );
        slots.insert(
            InstallStageOutputSlot::StoreMigrationReceipt,
            InstallStageOutputSlotForm::StoreMigrationReceipt(
                build_store_migration_receipt_form_descriptor(
                    StoreMigrationReceiptFormDescriptorOverrides::default(),
                ),
            ),
        );
        slots.insert(
            InstallStageOutputSlot::RedirectBackupReceipt,
            InstallStageOutputSlotForm::RedirectBackupReceipt(
                build_redirect_backup_receipt_form_descriptor(
                    RedirectBackupReceiptFormDescriptorOverrides::default(),
                ),
            ),
        );
        slots.insert(
            InstallStageOutputSlot::CompositionStatementReceipt,
            InstallStageOutputSlotForm::CompositionStatementReceipt(
                build_install_composition_form_descriptor(Default::default()),
            ),
        );
        slots.insert(
            InstallStageOutputSlot::HealthReport,
            InstallStageOutputSlotForm::HealthReport(build_health_report_form_descriptor(
                HealthReportFormDescriptorOverrides::default(),
            )),
        );
        slots.insert(
            InstallStageOutputSlot::CheckpointLedgerReceipt,
            InstallStageOutputSlotForm::CheckpointLedgerReceipt(
                build_checkpoint_ledger_receipt_form_descriptor(
                    CheckpointLedgerReceiptFormDescriptorOverrides::default(),
                ),
            ),
        );
        slots
    });
    let output_custody_modes = overrides.output_custody_modes.unwrap_or_else(|| {
        output_slots
            .keys()
            .map(|&slot| (slot, OutputSlotCustodyMode::PublicMultiUse))
            .collect()
    });
    InstallStageOutputForms {
        member_id: overrides
            .member_id
            .unwrap_or(InstallStageIdentifier::Coordinator),
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        entry_surface: overrides
            .entry_surface
            .unwrap_or(OnboardingEntrySurface::NpmBootstrap),
        control_surface: overrides
            .control_surface
            .unwrap_or(InstallControlSurface::Cli),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(InstallOperatingMode::FullNetworked),
        swarm_provisioning: overrides
            .swarm_provisioning
            .unwrap_or(SwarmClientProvisioningMode::OwnedDefault),
        identity_onboarding: overrides
            .identity_onboarding
            .unwrap_or(IdentityOnboardingMode::CreateNewIdentity),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(InstallStageFinalityMode::Compensable),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        consumed_single_use_input_slots: overrides
            .consumed_single_use_input_slots
            .unwrap_or_else(|| BTreeSet::from([InstallStageInputSlot::OnboardingSecret])),
        single_use_commit_mode: overrides
            .single_use_commit_mode
            .unwrap_or(Some(SingleUseCommitMode::DurableStoreCustody)),
        output_slots,
        output_custody_modes,
        output_inheritance: overrides.output_inheritance.unwrap_or_else(|| {
            let mut entries = BTreeSet::new();
            entries.insert(build_install_stage_output_inheritance(
                InstallStageOutputInheritanceOverrides::default(),
            ));
            entries.insert(build_install_stage_output_inheritance(
                InstallStageOutputInheritanceOverrides {
                    output_slot: Some(InstallStageOutputSlot::RedirectBackupReceipt),
                    inherited_from_input_slot: Some(InstallStageInputSlot::RedirectConfig),
                },
            ));
            entries
        }),
    }
}

/// Standalone production-typed function mock matching [`super::AdmitInstallStageCompositionFn`] with zero extra arguments, option bags, or call-recording state.
pub fn mock_admit_install_stage_composition(
    _declaration: &InstallStageMemberDeclaration,
    _plan_params: InstallStageAcceptancePlanParams,
    _input_forms: InstallStageInputForms,
) -> InstallStageAcceptanceReturn {
    Ok(build_install_stage_output_forms(
        InstallStageOutputFormsOverrides::default(),
    ))
}
