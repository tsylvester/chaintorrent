//! Member admission, collaborator-set, finality-ordering, and input-slot validation helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    InstallCompositionFormDescriptor, InstallConsentFormDescriptor, InstallOperatingMode,
    InstallOperationKind, InstallStageFinalityMode, InstallStageInputSlot,
    InstallStageMemberDeclaration, OnboardingSecretFormDescriptor, PlatformTargetFormDescriptor,
    RedirectFormDescriptor, RepairComponentKind, RepairFormDescriptor, UpdateFormDescriptor,
};

use super::interface::{
    ArtifactBundleFormDescriptor, InstallStageAcceptancePlanParams, InstallStageCompositionRefusal,
    InstallStageInputForms, InstallStageInputSlotForm, StoreRootIsolationFormDescriptor,
    UninstallRequestFormDescriptor,
};

pub(super) struct ExtractedInstallStageInputs<'a> {
    pub platform: &'a PlatformTargetFormDescriptor,
    pub artifact: Option<&'a ArtifactBundleFormDescriptor>,
    pub store_layout: Option<&'a StoreRootIsolationFormDescriptor>,
    pub consent: Option<&'a InstallConsentFormDescriptor>,
    pub redirect_config: Option<RedirectFormDescriptor>,
    pub composition: Option<&'a InstallCompositionFormDescriptor>,
    pub onboarding_secret: Option<&'a OnboardingSecretFormDescriptor>,
    pub update: Option<&'a UpdateFormDescriptor>,
    pub repair: Option<&'a RepairFormDescriptor>,
    pub uninstall: Option<&'a UninstallRequestFormDescriptor>,
}

pub(super) fn validate_member_and_finality(
    declaration: &InstallStageMemberDeclaration,
    plan_params: &InstallStageAcceptancePlanParams,
) -> Result<(), InstallStageCompositionRefusal> {
    let operation = plan_params.stage_params.operation();
    if !declaration.admitted_operations().contains(&operation) {
        return Err(InstallStageCompositionRefusal::OperationNotAdmitted {
            member_id: declaration.member_id(),
            operation,
        });
    }
    if plan_params.wired_inner_families != *declaration.inner_families() {
        return Err(InstallStageCompositionRefusal::CollaboratorSetMismatch {
            declared_families: declaration.inner_families().clone(),
            wired_families: plan_params.wired_inner_families.clone(),
        });
    }
    let plan_finality = plan_params.stage_params.finality_mode();
    if plan_finality != declaration.finality_mode() {
        return Err(InstallStageCompositionRefusal::FinalityModeMismatch {
            declaration_finality: declaration.finality_mode(),
            plan_finality,
        });
    }
    let idempotency_scope = plan_params.stage_params.idempotency_scope();
    match idempotency_scope {
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => {}
        ExecutionIdempotencyScopeKind::SagaCompensation
        | ExecutionIdempotencyScopeKind::SagaFinalizer => {
            return Err(
                InstallStageCompositionRefusal::DisallowedPrimaryExecutionScope {
                    idempotency_scope,
                },
            );
        }
    }
    let ordering = plan_params.finality_ordering;
    if declaration.finality_mode() == InstallStageFinalityMode::Resumable
        && ordering.has_downstream_or_concurrent_refusal_capable_stage
    {
        return Err(
            InstallStageCompositionRefusal::NonCompensableStageBeforeRefusalCapableStage {
                operation,
                finality_mode: declaration.finality_mode(),
            },
        );
    }
    if declaration.can_refuse_after_admission()
        && ordering.has_non_compensable_upstream_or_concurrent_irreversible_stage
    {
        return Err(
            InstallStageCompositionRefusal::RefusalCapableStageAfterNonCompensableStage {
                operation,
            },
        );
    }
    if declaration
        .finality_mode()
        .requires_compensation_and_finalizer()
    {
        if !ordering.finalizer_wired_in_plan || !ordering.compensation_wired_in_plan {
            return Err(
                InstallStageCompositionRefusal::CompensableSagaWiringMissing {
                    operation,
                    finalizer_wired: ordering.finalizer_wired_in_plan,
                    compensation_wired: ordering.compensation_wired_in_plan,
                },
            );
        }
    } else if ordering.finalizer_wired_in_plan || ordering.compensation_wired_in_plan {
        return Err(
            InstallStageCompositionRefusal::UnexpectedSagaWiringForResumableStage {
                operation,
                finalizer_wired: ordering.finalizer_wired_in_plan,
                compensation_wired: ordering.compensation_wired_in_plan,
            },
        );
    }
    Ok(())
}

fn required_input_slots_for_operation(
    operation: InstallOperationKind,
    operating_mode: InstallOperatingMode,
    input_forms: &InstallStageInputForms,
) -> Result<BTreeSet<InstallStageInputSlot>, InstallStageCompositionRefusal> {
    match operation {
        InstallOperationKind::CleanInstall => {
            let mut required = BTreeSet::from([
                InstallStageInputSlot::PlatformContext,
                InstallStageInputSlot::ArtifactBundle,
                InstallStageInputSlot::StoreRootLayout,
                InstallStageInputSlot::ConsentRecord,
                InstallStageInputSlot::RedirectConfig,
                InstallStageInputSlot::CompositionPlan,
            ]);
            if operating_mode == InstallOperatingMode::FullNetworked {
                required.insert(InstallStageInputSlot::OnboardingSecret);
            }
            Ok(required)
        }
        InstallOperationKind::IdempotentReinstall | InstallOperationKind::ResumeInterrupted => {
            Ok(BTreeSet::from([
                InstallStageInputSlot::PlatformContext,
                InstallStageInputSlot::ArtifactBundle,
                InstallStageInputSlot::StoreRootLayout,
                InstallStageInputSlot::ConsentRecord,
                InstallStageInputSlot::RedirectConfig,
                InstallStageInputSlot::CompositionPlan,
            ]))
        }
        InstallOperationKind::StoreRootMigration => Ok(BTreeSet::from([
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlot::StoreRootLayout,
        ])),
        InstallOperationKind::Repair => {
            if !input_forms
                .slots
                .contains_key(&InstallStageInputSlot::PlatformContext)
            {
                return Err(InstallStageCompositionRefusal::MissingRequiredInputSlot {
                    operation,
                    slot: InstallStageInputSlot::PlatformContext,
                });
            }
            let Some(InstallStageInputSlotForm::RepairRequest(repair)) =
                input_forms.slots.get(&InstallStageInputSlot::RepairRequest)
            else {
                return Err(InstallStageCompositionRefusal::MissingRequiredInputSlot {
                    operation,
                    slot: InstallStageInputSlot::RepairRequest,
                });
            };
            let mut required = BTreeSet::from([
                InstallStageInputSlot::PlatformContext,
                InstallStageInputSlot::RepairRequest,
            ]);
            let components = repair.target_components();
            if components.contains(&RepairComponentKind::Binaries) {
                required.insert(InstallStageInputSlot::ArtifactBundle);
            }
            if components.contains(&RepairComponentKind::StorePermissions) {
                required.insert(InstallStageInputSlot::StoreRootLayout);
            }
            if components.contains(&RepairComponentKind::AdapterComposition) {
                required.insert(InstallStageInputSlot::CompositionPlan);
            }
            Ok(required)
        }
        InstallOperationKind::SignedAtomicUpdate => Ok(BTreeSet::from([
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlot::ArtifactBundle,
            InstallStageInputSlot::CompositionPlan,
            InstallStageInputSlot::UpdateManifest,
        ])),
        InstallOperationKind::StatePreservingUninstall => Ok(BTreeSet::from([
            InstallStageInputSlot::PlatformContext,
            InstallStageInputSlot::UninstallRequest,
        ])),
    }
}

fn admitted_input_slots_for_operation(
    operation: InstallOperationKind,
    operating_mode: InstallOperatingMode,
    mut required: BTreeSet<InstallStageInputSlot>,
) -> BTreeSet<InstallStageInputSlot> {
    match operation {
        InstallOperationKind::CleanInstall => {}
        InstallOperationKind::IdempotentReinstall | InstallOperationKind::ResumeInterrupted => {
            if operating_mode == InstallOperatingMode::FullNetworked {
                required.insert(InstallStageInputSlot::OnboardingSecret);
            }
        }
        InstallOperationKind::StoreRootMigration => {
            required.insert(InstallStageInputSlot::ConsentRecord);
        }
        InstallOperationKind::Repair => {
            required.insert(InstallStageInputSlot::ArtifactBundle);
            required.insert(InstallStageInputSlot::StoreRootLayout);
            required.insert(InstallStageInputSlot::ConsentRecord);
            required.insert(InstallStageInputSlot::RedirectConfig);
            required.insert(InstallStageInputSlot::CompositionPlan);
            if operating_mode == InstallOperatingMode::FullNetworked {
                required.insert(InstallStageInputSlot::OnboardingSecret);
            }
        }
        InstallOperationKind::SignedAtomicUpdate
        | InstallOperationKind::StatePreservingUninstall => {
            required.insert(InstallStageInputSlot::StoreRootLayout);
            required.insert(InstallStageInputSlot::ConsentRecord);
        }
    }
    required
}

pub(super) fn validate_and_extract_input_slots<'a>(
    declaration: &InstallStageMemberDeclaration,
    plan_params: &InstallStageAcceptancePlanParams,
    input_forms: &'a InstallStageInputForms,
) -> Result<ExtractedInstallStageInputs<'a>, InstallStageCompositionRefusal> {
    for (&map_slot, slot_form) in &input_forms.slots {
        let descriptor_slot = slot_form.input_slot();
        if descriptor_slot != map_slot {
            return Err(InstallStageCompositionRefusal::InputSlotKeyMismatch {
                map_slot,
                descriptor_slot,
            });
        }
    }
    let operating_mode = plan_params.stage_params.operating_mode();
    if operating_mode == InstallOperatingMode::CacheOnly
        && input_forms
            .slots
            .contains_key(&InstallStageInputSlot::OnboardingSecret)
    {
        return Err(InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret);
    }
    for &slot in input_forms.slots.keys() {
        if !declaration.accepted_input_slots().contains(&slot) {
            return Err(InstallStageCompositionRefusal::InputSlotNotDeclared { slot });
        }
    }
    let operation = plan_params.stage_params.operation();
    let required = required_input_slots_for_operation(operation, operating_mode, input_forms)?;
    for &slot in &required {
        if !input_forms.slots.contains_key(&slot) {
            return Err(InstallStageCompositionRefusal::MissingRequiredInputSlot {
                operation,
                slot,
            });
        }
    }
    let admitted = admitted_input_slots_for_operation(operation, operating_mode, required);
    for &slot in input_forms.slots.keys() {
        if !admitted.contains(&slot) {
            return Err(InstallStageCompositionRefusal::UnexpectedInputSlot { operation, slot });
        }
    }

    let mut platform = None;
    let mut artifact = None;
    let mut store_layout = None;
    let mut consent = None;
    let mut redirect_config = None;
    let mut composition = None;
    let mut onboarding_secret = None;
    let mut update = None;
    let mut repair = None;
    let mut uninstall = None;
    for slot_form in input_forms.slots.values() {
        match slot_form {
            InstallStageInputSlotForm::PlatformContext(v) => platform = Some(v),
            InstallStageInputSlotForm::ArtifactBundle(v) => artifact = Some(v),
            InstallStageInputSlotForm::StoreRootLayout(v) => store_layout = Some(v),
            InstallStageInputSlotForm::ConsentRecord(v) => consent = Some(v),
            InstallStageInputSlotForm::RedirectConfig(v) => redirect_config = Some(*v),
            InstallStageInputSlotForm::CompositionPlan(v) => composition = Some(v),
            InstallStageInputSlotForm::OnboardingSecret(v) => onboarding_secret = Some(v),
            InstallStageInputSlotForm::UpdateManifest(v) => update = Some(v),
            InstallStageInputSlotForm::RepairRequest(v) => repair = Some(v),
            InstallStageInputSlotForm::UninstallRequest(v) => uninstall = Some(v),
        }
    }
    let Some(platform) = platform else {
        return Err(InstallStageCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: InstallStageInputSlot::PlatformContext,
        });
    };
    Ok(ExtractedInstallStageInputs {
        platform,
        artifact,
        store_layout,
        consent,
        redirect_config,
        composition,
        onboarding_secret,
        update,
        repair,
        uninstall,
    })
}
