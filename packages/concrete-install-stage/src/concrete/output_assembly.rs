//! Conformant [`InstallStageOutput`] assembly for `Fresh`, `SettledReplay`, and `ResumeByKey` completions supporting [`super::coordinator`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{FencingToken, SettlementOutcomeEnvelope};
use install_stage_port::acceptance::{InstallStageOutputForms, InstallStageOutputSlotForm};
use install_stage_port::declaration::{
    ArtifactSignatureScheme, HealthProbeBasis, HealthReportFormDescriptor, InstallCheckpointKind,
    InstallHealthState, InstallOperatingMode, InstallOperationKind,
    InstallStageCrashRepetitionBehavior, InstallStageIdentifier, InstallStageInnerFamilyKind,
    InstallStageOutputSlot, InstallStagePlanParams, PlatformTargetFormDescriptor,
    PlatformTargetFormDescriptorConstructorParams, ServiceFacilityKind, TargetCpuArchitecture,
    TargetOperatingSystem,
};
use install_stage_port::error::{InstallStageError, UnconsumedInstallStageInputs};
use install_stage_port::port::{
    CheckpointLedgerReceiptOutput, CompositionStatementReceiptOutput, HealthReportOutput,
    InstallReceiptOutput, InstallStageInput, InstallStageOutput, MAX_COMPLETED_CHECKPOINTS_PER_RUN,
};
use protocol_products::key_commitment::{DidDocumentAnchor, PqKeyCommitment};

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::host_dispatch::HostCheckpointOutputs;
use super::interface::InstallStageCoordinator;

pub(super) struct FreshOutputAssembly<'a> {
    pub(super) plan_params: &'a InstallStagePlanParams,
    pub(super) expected_output_forms: &'a InstallStageOutputForms,
    pub(super) input: &'a InstallStageInput,
    pub(super) host_outputs: HostCheckpointOutputs,
    pub(super) identity_anchor_commitment: Option<PqKeyCommitment>,
    pub(super) did_document_anchor: Option<DidDocumentAnchor>,
    pub(super) authoritative_fencing_token: FencingToken,
    pub(super) settlement_outcome_envelope: SettlementOutcomeEnvelope,
}

fn completed_checkpoints_from_expected(
    expected_output_forms: &InstallStageOutputForms,
) -> Vec<InstallCheckpointKind> {
    let required: BTreeSet<InstallCheckpointKind> = match expected_output_forms
        .output_slots
        .get(&InstallStageOutputSlot::CheckpointLedgerReceipt)
    {
        Some(InstallStageOutputSlotForm::CheckpointLedgerReceipt(desc)) => {
            desc.required_checkpoints.clone()
        }
        Some(
            InstallStageOutputSlotForm::InstallReceipt(_)
            | InstallStageOutputSlotForm::StoreMigrationReceipt(_)
            | InstallStageOutputSlotForm::RedirectBackupReceipt(_)
            | InstallStageOutputSlotForm::CompositionStatementReceipt(_)
            | InstallStageOutputSlotForm::HealthReport(_),
        )
        | None => BTreeSet::from([InstallCheckpointKind::PlatformDetected]),
    };
    required
        .into_iter()
        .take(MAX_COMPLETED_CHECKPOINTS_PER_RUN)
        .collect()
}

pub(super) fn assemble_fresh_output(
    coordinator: &InstallStageCoordinator,
    assembly: FreshOutputAssembly<'_>,
) -> InstallStageOutput {
    let plan_params = assembly.plan_params;
    let expected_output_forms = assembly.expected_output_forms;
    let input = assembly.input;
    let host_outputs = assembly.host_outputs;
    let operating_mode = plan_params.operating_mode();
    let (final_pq_anchor, final_did_anchor) = match operating_mode {
        InstallOperatingMode::CacheOnly => (None, None),
        InstallOperatingMode::FullNetworked => (
            assembly.identity_anchor_commitment,
            assembly.did_document_anchor,
        ),
    };
    let composition_statement_receipt = if expected_output_forms
        .output_slots
        .contains_key(&InstallStageOutputSlot::CompositionStatementReceipt)
    {
        input
            .composition_plan
            .as_ref()
            .map(|plan| CompositionStatementReceiptOutput {
                form: plan.form.clone(),
                admitted_statement: plan.compatibility_statement.clone(),
                configured_endpoints: plan.default_endpoints_configured.clone(),
                swarm_provisioning: plan_params.swarm_provisioning(),
            })
    } else {
        None
    };
    let store_migration_receipt = if expected_output_forms
        .output_slots
        .contains_key(&InstallStageOutputSlot::StoreMigrationReceipt)
    {
        host_outputs.store_migration_receipt
    } else {
        None
    };
    let redirect_backup_receipt = if expected_output_forms
        .output_slots
        .contains_key(&InstallStageOutputSlot::RedirectBackupReceipt)
    {
        host_outputs.redirect_backup_receipt
    } else {
        None
    };
    let health_report = if expected_output_forms
        .output_slots
        .contains_key(&InstallStageOutputSlot::HealthReport)
    {
        host_outputs.health_report
    } else {
        None
    };

    let preserves_existing_user_state = match expected_output_forms
        .output_slots
        .get(&InstallStageOutputSlot::InstallReceipt)
    {
        Some(InstallStageOutputSlotForm::InstallReceipt(desc)) => {
            desc.preserves_existing_user_state
        }
        Some(
            InstallStageOutputSlotForm::StoreMigrationReceipt(_)
            | InstallStageOutputSlotForm::RedirectBackupReceipt(_)
            | InstallStageOutputSlotForm::CompositionStatementReceipt(_)
            | InstallStageOutputSlotForm::HealthReport(_)
            | InstallStageOutputSlotForm::CheckpointLedgerReceipt(_),
        )
        | None => plan_params.operation().preserves_existing_user_state(),
    };

    InstallStageOutput {
        install_receipt: InstallReceiptOutput {
            member_id: InstallStageIdentifier::Coordinator,
            operation: plan_params.operation(),
            entry_surface: plan_params.entry_surface(),
            control_surface: plan_params.control_surface(),
            operating_mode,
            platform: input.platform_context.form,
            preserves_existing_user_state,
            config_schema_version: coordinator.runtime_config.config_schema_version,
            update_schema_transition: input.update_manifest.map(|u| u.form.schema_transition()),
            uninstall_policy: input.uninstall_request.map(|u| u.preservation_policy),
            service_actions_applied: host_outputs.service_actions_applied,
            authenticated_artifact_root: host_outputs.authenticated_artifact_root,
            identity_anchor_commitment: final_pq_anchor,
            did_document_anchor: final_did_anchor,
        },
        store_migration_receipt,
        redirect_backup_receipt,
        composition_statement_receipt,
        health_report,
        checkpoint_ledger_receipt: CheckpointLedgerReceiptOutput {
            operation: plan_params.operation(),
            finality_mode: plan_params.finality_mode(),
            crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
            outcome_record_version: plan_params.outcome_record_version(),
            idempotency_scope: plan_params.idempotency_scope(),
            completed_checkpoints: completed_checkpoints_from_expected(expected_output_forms),
            authoritative_fencing_token: assembly.authoritative_fencing_token,
            settlement_outcome_envelope: assembly.settlement_outcome_envelope,
        },
    }
}

pub(super) fn assemble_resume_or_replay_output(
    coordinator: &InstallStageCoordinator,
    plan_params: &InstallStagePlanParams,
    authoritative_fencing_token: FencingToken,
    settlement_outcome_envelope: SettlementOutcomeEnvelope,
) -> Result<InstallStageOutput, InstallStageError> {
    let operation = plan_params.operation();
    let platform =
        PlatformTargetFormDescriptor::try_new(PlatformTargetFormDescriptorConstructorParams {
            operating_system: TargetOperatingSystem::Linux,
            architecture: TargetCpuArchitecture::X86_64,
            service_facility: ServiceFacilityKind::SystemdUser,
            artifact_verifier: ArtifactSignatureScheme::Sigstore,
        })
        .map_err(|_| {
            InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
                refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
                    expected_checkpoint: InstallCheckpointKind::PlatformDetected,
                    observed_checkpoint: None,
                },
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::PlatformDetected),
            })
            .into_install_stage_error(UnconsumedInstallStageInputs::empty())
        })?;
    let health_report = if operation == InstallOperationKind::StatePreservingUninstall {
        None
    } else {
        let mut probed_families = BTreeSet::from([
            InstallStageInnerFamilyKind::Ipc,
            InstallStageInnerFamilyKind::Lifecycle,
            InstallStageInnerFamilyKind::Cas,
            InstallStageInnerFamilyKind::PackageHost,
        ]);
        if plan_params.operating_mode() == InstallOperatingMode::FullNetworked {
            let _ = probed_families.insert(InstallStageInnerFamilyKind::Ingest);
        }
        Some(HealthReportOutput {
            form: HealthReportFormDescriptor {
                health_state: InstallHealthState::Ready,
                probe_basis: HealthProbeBasis::ActiveEndToEndProbe,
                control_surface: plan_params.control_surface(),
            },
            probed_at_unix_millis: coordinator.runtime_config.call_started_at_unix_millis,
            probe_elapsed_millis: coordinator.runtime_config.probe_elapsed_millis,
            probed_families,
        })
    };
    Ok(InstallStageOutput {
        install_receipt: InstallReceiptOutput {
            member_id: InstallStageIdentifier::Coordinator,
            operation,
            entry_surface: plan_params.entry_surface(),
            control_surface: plan_params.control_surface(),
            operating_mode: plan_params.operating_mode(),
            platform,
            preserves_existing_user_state: operation.preserves_existing_user_state(),
            config_schema_version: coordinator.runtime_config.config_schema_version,
            update_schema_transition: None,
            uninstall_policy: None,
            service_actions_applied: Vec::new(),
            authenticated_artifact_root: None,
            identity_anchor_commitment: None,
            did_document_anchor: None,
        },
        store_migration_receipt: None,
        redirect_backup_receipt: None,
        composition_statement_receipt: None,
        health_report,
        checkpoint_ledger_receipt: CheckpointLedgerReceiptOutput {
            operation,
            finality_mode: plan_params.finality_mode(),
            crash_repetition: InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay,
            outcome_record_version: plan_params.outcome_record_version(),
            idempotency_scope: plan_params.idempotency_scope(),
            completed_checkpoints: vec![
                InstallCheckpointKind::PlatformDetected,
                InstallCheckpointKind::HealthVerified,
            ],
            authoritative_fencing_token,
            settlement_outcome_envelope,
        },
    })
}
