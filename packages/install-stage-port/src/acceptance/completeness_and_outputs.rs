//! Declaration inner-family, cross-slot-relation, durable-checkpoint, and emitted-output-slot completeness checks plus admitted output-form emission for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;

use crate::declaration::{
    HealthProbeBasis, HealthReportFormDescriptor, InstallCheckpointKind, InstallConsentItem,
    InstallHealthState, InstallOperatingMode, InstallOperationKind, InstallStageFinalityMode,
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageMemberDeclaration,
    InstallStageOutputInheritance, InstallStageOutputSlot, InstallStageSlotRelation,
    RedirectConsentDecision, RepairComponentKind, SwarmClientProvisioningMode,
};

use super::interface::{
    CheckpointLedgerReceiptFormDescriptor, InstallReceiptFormDescriptor,
    InstallStageAcceptancePlanParams, InstallStageCompositionRefusal, InstallStageInputForms,
    InstallStageOutputForms, InstallStageOutputSlotForm, RedirectBackupReceiptFormDescriptor,
    StoreMigrationReceiptFormDescriptor,
};
use super::validation::ExtractedInstallStageInputs;

fn required_inner_families(
    plan_params: &InstallStageAcceptancePlanParams,
    inputs: &ExtractedInstallStageInputs<'_>,
) -> BTreeSet<InstallStageInnerFamilyKind> {
    let operation = plan_params.stage_params.operation();
    let operating_mode = plan_params.stage_params.operating_mode();
    let is_uninstall = operation == InstallOperationKind::StatePreservingUninstall;

    let mut required = BTreeSet::from([
        InstallStageInnerFamilyKind::PlatformPaths,
        InstallStageInnerFamilyKind::Lifecycle,
        InstallStageInnerFamilyKind::Storage,
        InstallStageInnerFamilyKind::Filesystem,
        InstallStageInnerFamilyKind::IdempotencyStore,
    ]);
    if !is_uninstall {
        required.insert(InstallStageInnerFamilyKind::Ipc);
    }
    if inputs.artifact.is_some() {
        required.insert(InstallStageInnerFamilyKind::ArtifactVerifier);
    }
    let removes_plaintext_cas = is_uninstall
        && inputs
            .uninstall
            .is_some_and(|u| !u.preservation_policy.preserves_plaintext_cas());
    if inputs.store_layout.is_some() || inputs.composition.is_some() || removes_plaintext_cas {
        required.insert(InstallStageInnerFamilyKind::Cas);
    }
    let redirect_mutates = inputs
        .redirect_config
        .is_some_and(|r| r.requires_backup_snapshot());
    if redirect_mutates || is_uninstall {
        required.insert(InstallStageInnerFamilyKind::Redirect);
    }
    let firewall_accepted = inputs.consent.is_some_and(|c| {
        c.item_decisions()
            .get(&InstallConsentItem::OsPermissionOrFirewall)
            == Some(&RedirectConsentDecision::Accepted)
    });
    if firewall_accepted {
        required.insert(InstallStageInnerFamilyKind::Firewall);
    }
    if inputs.composition.is_some() {
        required.insert(InstallStageInnerFamilyKind::PackageHost);
        required.insert(InstallStageInnerFamilyKind::Ingest);
        if operating_mode == InstallOperatingMode::FullNetworked {
            for family in [
                InstallStageInnerFamilyKind::Custody,
                InstallStageInnerFamilyKind::Identity,
                InstallStageInnerFamilyKind::Submission,
                InstallStageInnerFamilyKind::Chain,
                InstallStageInnerFamilyKind::Hashing,
                InstallStageInnerFamilyKind::Kdf,
                InstallStageInnerFamilyKind::Signature,
                InstallStageInnerFamilyKind::ChainForms,
                InstallStageInnerFamilyKind::Envelope,
            ] {
                required.insert(family);
            }
            if plan_params.stage_params.swarm_provisioning()
                == SwarmClientProvisioningMode::OwnedDefault
            {
                required.insert(InstallStageInnerFamilyKind::Transport);
                required.insert(InstallStageInnerFamilyKind::Discovery);
                required.insert(InstallStageInnerFamilyKind::SeedHost);
            }
        }
    }
    if inputs.onboarding_secret.is_some() {
        required.insert(InstallStageInnerFamilyKind::CredentialStore);
        required.insert(InstallStageInnerFamilyKind::Custody);
        required.insert(InstallStageInnerFamilyKind::Identity);
        required.insert(InstallStageInnerFamilyKind::AtRestCipher);
    }
    let removes_identity = is_uninstall
        && inputs
            .uninstall
            .is_some_and(|u| !u.preservation_policy.preserves_identity_and_recovery());
    if removes_identity {
        required.insert(InstallStageInnerFamilyKind::CredentialStore);
        required.insert(InstallStageInnerFamilyKind::Custody);
    }
    required
}

fn required_slot_relations(
    declaration: &InstallStageMemberDeclaration,
    plan_params: &InstallStageAcceptancePlanParams,
    inputs: &ExtractedInstallStageInputs<'_>,
) -> BTreeSet<InstallStageSlotRelation> {
    let operation = plan_params.stage_params.operation();
    let operating_mode = plan_params.stage_params.operating_mode();
    let is_uninstall = operation == InstallOperationKind::StatePreservingUninstall;

    let mut required =
        BTreeSet::from([InstallStageSlotRelation::PlatformMatchesArtifactVerifierAndService]);
    if inputs.store_layout.is_some() {
        required.insert(InstallStageSlotRelation::StoreRootsDistinctAndComplete);
    }
    if operating_mode == InstallOperatingMode::CacheOnly || inputs.consent.is_some() {
        required.insert(InstallStageSlotRelation::CacheOnlyForbidsIdentityAndNetworkConsent);
    }
    if inputs
        .redirect_config
        .is_some_and(|r| r.requires_backup_snapshot())
        || is_uninstall
    {
        required.insert(InstallStageSlotRelation::AcceptedRedirectRequiresBackupSnapshot);
    }
    if inputs.composition.is_some() {
        required.insert(InstallStageSlotRelation::CompositionMatchesReleaseCompatibilitySet);
    }
    if !is_uninstall {
        required.insert(InstallStageSlotRelation::ReadyHealthRequiresActiveProbe);
    }
    if operation == InstallOperationKind::SignedAtomicUpdate {
        required.insert(InstallStageSlotRelation::UpdateTransitionMatchesSchemaVersions);
    }
    if is_uninstall {
        required
            .insert(InstallStageSlotRelation::UninstallPreservesUserStateUnlessExplicitlyConfirmed);
    }
    if declaration.refusal_can_follow_own_effect()
        || declaration.finality_mode() == InstallStageFinalityMode::Compensable
    {
        required.insert(InstallStageSlotRelation::PostEffectRefusalRequiresCompensableFinality);
    }
    required
}

fn required_checkpoints(
    declaration: &InstallStageMemberDeclaration,
    operation: InstallOperationKind,
    inputs: &ExtractedInstallStageInputs<'_>,
) -> BTreeSet<InstallCheckpointKind> {
    let is_uninstall = operation == InstallOperationKind::StatePreservingUninstall;
    let mut required = BTreeSet::from([InstallCheckpointKind::PlatformDetected]);
    if inputs.artifact.is_some() {
        required.insert(InstallCheckpointKind::ArtifactsAuthenticated);
    }
    if inputs.store_layout.is_some() {
        required.insert(InstallCheckpointKind::StoresProvisioned);
    }
    if declaration.finality_mode() == InstallStageFinalityMode::Compensable {
        required.insert(InstallCheckpointKind::ConfigBackedUp);
    }
    let needs_service_registered = match operation {
        InstallOperationKind::CleanInstall
        | InstallOperationKind::IdempotentReinstall
        | InstallOperationKind::ResumeInterrupted
        | InstallOperationKind::SignedAtomicUpdate
        | InstallOperationKind::StatePreservingUninstall => true,
        InstallOperationKind::StoreRootMigration => false,
        InstallOperationKind::Repair => inputs.repair.is_some_and(|repair| {
            repair
                .target_components()
                .contains(&RepairComponentKind::ServiceRegistration)
        }),
    };
    if needs_service_registered {
        required.insert(InstallCheckpointKind::ServiceRegistered);
    }
    if inputs
        .redirect_config
        .is_some_and(|r| r.requires_backup_snapshot())
        || is_uninstall
    {
        required.insert(InstallCheckpointKind::RedirectApplied);
    }
    if inputs.composition.is_some() {
        required.insert(InstallCheckpointKind::CompositionAdmitted);
    }
    if inputs.onboarding_secret.is_some() {
        required.insert(InstallCheckpointKind::IdentityAndCustodyInitialized);
    }
    if !is_uninstall {
        required.insert(InstallCheckpointKind::HealthVerified);
    }
    required
}

pub(super) fn validate_completeness_and_emit_outputs(
    declaration: &InstallStageMemberDeclaration,
    plan_params: &InstallStageAcceptancePlanParams,
    input_forms: &InstallStageInputForms,
    inputs: &ExtractedInstallStageInputs<'_>,
) -> Result<InstallStageOutputForms, InstallStageCompositionRefusal> {
    let operation = plan_params.stage_params.operation();

    let req_families = required_inner_families(plan_params, inputs);
    for family in InstallStageInnerFamilyKind::ALL {
        if req_families.contains(&family) && !declaration.inner_families().contains(&family) {
            return Err(InstallStageCompositionRefusal::MissingRequiredInnerFamily {
                operation,
                inner_family: family,
            });
        }
    }

    let req_relations = required_slot_relations(declaration, plan_params, inputs);
    for relation in InstallStageSlotRelation::ALL {
        if req_relations.contains(&relation)
            && !declaration.cross_slot_relations().contains(&relation)
        {
            return Err(
                InstallStageCompositionRefusal::MissingRequiredSlotRelation {
                    operation,
                    relation,
                },
            );
        }
    }

    let req_checkpoints = required_checkpoints(declaration, operation, inputs);
    for checkpoint in InstallCheckpointKind::ALL {
        if req_checkpoints.contains(&checkpoint)
            && !declaration.admitted_checkpoints().contains(&checkpoint)
        {
            return Err(InstallStageCompositionRefusal::MissingRequiredCheckpoint {
                operation,
                checkpoint,
            });
        }
    }

    let is_uninstall = operation == InstallOperationKind::StatePreservingUninstall;
    let redirect_mutates = inputs
        .redirect_config
        .is_some_and(|r| r.requires_backup_snapshot());

    let mut emitted = BTreeSet::from([
        InstallStageOutputSlot::InstallReceipt,
        InstallStageOutputSlot::CheckpointLedgerReceipt,
    ]);
    if inputs.store_layout.is_some() {
        emitted.insert(InstallStageOutputSlot::StoreMigrationReceipt);
    }
    if redirect_mutates || is_uninstall {
        emitted.insert(InstallStageOutputSlot::RedirectBackupReceipt);
    }
    if inputs.composition.is_some() {
        emitted.insert(InstallStageOutputSlot::CompositionStatementReceipt);
    }
    if !is_uninstall {
        emitted.insert(InstallStageOutputSlot::HealthReport);
    }
    for &slot in &emitted {
        if !declaration.emitted_output_slots().contains(&slot) {
            return Err(InstallStageCompositionRefusal::OutputSlotNotDeclared { operation, slot });
        }
    }

    let preserves_existing_user_state = if is_uninstall {
        inputs.uninstall.is_some_and(|u| {
            u.preservation_policy.preserves_identity_and_recovery()
                && u.preservation_policy.preserves_plaintext_cas()
        })
    } else {
        operation.preserves_existing_user_state()
    };

    let mut output_slots: BTreeMap<InstallStageOutputSlot, InstallStageOutputSlotForm> =
        BTreeMap::new();
    output_slots.insert(
        InstallStageOutputSlot::InstallReceipt,
        InstallStageOutputSlotForm::InstallReceipt(InstallReceiptFormDescriptor {
            operation,
            entry_surface: plan_params.stage_params.entry_surface(),
            control_surface: plan_params.stage_params.control_surface(),
            operating_mode: plan_params.stage_params.operating_mode(),
            platform: *inputs.platform,
            preserves_existing_user_state,
            update_schema_transition: inputs.update.map(|u| u.schema_transition()),
            uninstall_policy: inputs.uninstall.map(|u| u.preservation_policy),
        }),
    );
    if let Some(store_layout) = inputs.store_layout {
        output_slots.insert(
            InstallStageOutputSlot::StoreMigrationReceipt,
            InstallStageOutputSlotForm::StoreMigrationReceipt(
                StoreMigrationReceiptFormDescriptor {
                    layout: store_layout.layout.clone(),
                    ipc_isolated_from_store_roots: store_layout.ipc_isolated_from_store_roots,
                    operation,
                },
            ),
        );
    }
    if redirect_mutates || is_uninstall {
        output_slots.insert(
            InstallStageOutputSlot::RedirectBackupReceipt,
            InstallStageOutputSlotForm::RedirectBackupReceipt(
                RedirectBackupReceiptFormDescriptor {
                    redirect_form: inputs
                        .redirect_config
                        .filter(|r| r.requires_backup_snapshot()),
                    backup_snapshot_required: true,
                },
            ),
        );
    }
    if let Some(composition) = inputs.composition {
        output_slots.insert(
            InstallStageOutputSlot::CompositionStatementReceipt,
            InstallStageOutputSlotForm::CompositionStatementReceipt(composition.clone()),
        );
    }
    if !is_uninstall {
        output_slots.insert(
            InstallStageOutputSlot::HealthReport,
            InstallStageOutputSlotForm::HealthReport(HealthReportFormDescriptor {
                health_state: InstallHealthState::Ready,
                probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
                control_surface: plan_params.stage_params.control_surface(),
            }),
        );
    }
    output_slots.insert(
        InstallStageOutputSlot::CheckpointLedgerReceipt,
        InstallStageOutputSlotForm::CheckpointLedgerReceipt(
            CheckpointLedgerReceiptFormDescriptor {
                operation,
                finality_mode: declaration.finality_mode(),
                crash_repetition: declaration.crash_repetition(),
                outcome_record_version: plan_params.stage_params.outcome_record_version(),
                idempotency_scope: plan_params.stage_params.idempotency_scope(),
                required_checkpoints: req_checkpoints,
            },
        ),
    );

    let output_custody_modes: BTreeMap<InstallStageOutputSlot, OutputSlotCustodyMode> =
        output_slots
            .iter()
            .map(|(&slot, form)| (slot, form.custody_mode()))
            .collect();
    let consumed_single_use_input_slots = if inputs.onboarding_secret.is_some() {
        BTreeSet::from([InstallStageInputSlot::OnboardingSecret])
    } else {
        BTreeSet::new()
    };
    let single_use_commit_mode = inputs.onboarding_secret.map(|secret| secret.commit_mode());
    let output_inheritance: BTreeSet<InstallStageOutputInheritance> = declaration
        .output_inheritance()
        .iter()
        .copied()
        .filter(|entry| {
            input_forms
                .slots
                .contains_key(&entry.inherited_from_input_slot)
                && output_slots.contains_key(&entry.output_slot)
        })
        .collect();

    Ok(InstallStageOutputForms {
        member_id: declaration.member_id(),
        operation,
        entry_surface: plan_params.stage_params.entry_surface(),
        control_surface: plan_params.stage_params.control_surface(),
        operating_mode: plan_params.stage_params.operating_mode(),
        swarm_provisioning: plan_params.stage_params.swarm_provisioning(),
        identity_onboarding: plan_params.stage_params.identity_onboarding(),
        finality_mode: declaration.finality_mode(),
        crash_repetition: declaration.crash_repetition(),
        outcome_record_version: plan_params.stage_params.outcome_record_version(),
        idempotency_scope: plan_params.stage_params.idempotency_scope(),
        consumed_single_use_input_slots,
        single_use_commit_mode,
        output_slots,
        output_custody_modes,
        output_inheritance,
    })
}
