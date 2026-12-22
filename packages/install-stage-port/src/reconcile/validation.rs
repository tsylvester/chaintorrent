//! Pre-dispatch validation, scope admission, custody-slot expectation derivation, store output operation classification, and emitted stage output conformance verification for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken,
    MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode, SettlementOutcomePayload,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, MAX_SCAN_BATCH_RECORDS,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, LapsedRecordsListedResponse, StageOutcomeSettledResponse,
    StageResumedOrReplayResponse,
};

use crate::acceptance::{
    InstallStageInputForms, InstallStageInputSlotForm, InstallStageOutputForms,
    InstallStageOutputSlotForm, admit_install_stage_composition,
};
use crate::declaration::{
    InstallOperatingMode, InstallStageFinalityMode, InstallStageIdentifier, InstallStageInputSlot,
    InstallStageOutputSlot,
};
use crate::port::{
    InstallStageOutput, MAX_COMPLETED_CHECKPOINTS_PER_RUN, MAX_SERVICE_ACTIONS_PER_RUN,
};

use super::interface::{
    InstallStageOutputConformanceFailure, InstallStageReconcileDeps, InstallStageReconcileError,
    InstallStageReconcileParams, InstallStageReconcilePayload,
    InstallStageReconcileRegisteredMember, InstallStageReconcileTarget,
};

pub(super) struct ValidatedPreflight<'a> {
    pub(super) registered_member: &'a InstallStageReconcileRegisteredMember,
    pub(super) admitted_outputs: InstallStageOutputForms,
}

pub(super) const fn is_execution_scope_admitted(
    key_scope: ExecutionIdempotencyScopeKind,
    plan_scope: ExecutionIdempotencyScopeKind,
    finality_mode: InstallStageFinalityMode,
) -> bool {
    match (key_scope, plan_scope) {
        (
            ExecutionIdempotencyScopeKind::StageExecution,
            ExecutionIdempotencyScopeKind::StageExecution,
        )
        | (
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        )
        | (
            ExecutionIdempotencyScopeKind::SagaCompensation,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        )
        | (
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ) => true,
        (
            ExecutionIdempotencyScopeKind::SagaCompensation
            | ExecutionIdempotencyScopeKind::SagaFinalizer,
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ) => match finality_mode {
            InstallStageFinalityMode::Compensable => true,
            InstallStageFinalityMode::Resumable => false,
        },
        (
            ExecutionIdempotencyScopeKind::StageExecution,
            ExecutionIdempotencyScopeKind::InnerFamilyCall
            | ExecutionIdempotencyScopeKind::SagaCompensation
            | ExecutionIdempotencyScopeKind::SagaFinalizer,
        )
        | (
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::SagaCompensation
            | ExecutionIdempotencyScopeKind::SagaFinalizer,
        )
        | (
            ExecutionIdempotencyScopeKind::SagaCompensation,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        )
        | (
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ) => false,
    }
}

pub(super) fn validate_preflight<'a>(
    deps: &'a InstallStageReconcileDeps,
    params: &InstallStageReconcileParams,
    payload: &InstallStageReconcilePayload,
) -> Result<ValidatedPreflight<'a>, InstallStageReconcileError> {
    let Some(registered_member) = deps.install_stage_members.get(&params.member_id) else {
        return Err(InstallStageReconcileError::UnselectedMember {
            member_id: params.member_id,
        });
    };
    let actual_member_id = registered_member.declaration.member_id();
    if actual_member_id != params.member_id {
        return Err(InstallStageReconcileError::DeclarationMemberMismatch {
            expected: params.member_id,
            actual: actual_member_id,
        });
    }

    let admitted_outputs = admit_install_stage_composition(
        &registered_member.declaration,
        params.stage_acceptance_params.clone(),
        payload.stage_input_forms.clone(),
    )
    .map_err(|refusal| InstallStageReconcileError::CompositionRefused(Box::new(refusal)))?;

    let stage_lease_ttl_millis = params
        .stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();
    let store_lease_duration_millis = params
        .store_call_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    if store_lease_duration_millis != stage_lease_ttl_millis {
        return Err(InstallStageReconcileError::LeaseTtlMismatch {
            stage_lease_ttl_millis,
            store_lease_duration_millis,
        });
    }

    let store_plan = &params.store_call_params.plan_params;
    if !store_plan
        .admitted_tables()
        .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes)
    {
        return Err(InstallStageReconcileError::StoreCapabilitiesInsufficient {
            missing_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            missing_operation: None,
        });
    }
    let admitted_ops = store_plan.admitted_operations();
    for required_op in [
        IdempotencyStoreOperationKind::ResumeStageByKey,
        IdempotencyStoreOperationKind::SettleStageOutcome,
    ] {
        if !admitted_ops.contains(&required_op) {
            return Err(InstallStageReconcileError::StoreCapabilitiesInsufficient {
                missing_table: None,
                missing_operation: Some(required_op),
            });
        }
    }
    match &payload.target {
        InstallStageReconcileTarget::LapsedBatch { .. } => {
            if !admitted_ops.contains(&IdempotencyStoreOperationKind::ListLapsedRecords) {
                return Err(InstallStageReconcileError::StoreCapabilitiesInsufficient {
                    missing_table: None,
                    missing_operation: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
                });
            }
        }
        InstallStageReconcileTarget::SingleKey { .. } => {}
    }

    if payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(InstallStageReconcileError::ZeroCallTimestamp);
    }

    match &payload.target {
        InstallStageReconcileTarget::LapsedBatch { batch_limit, .. } => {
            if *batch_limit == 0_u16 || *batch_limit > MAX_SCAN_BATCH_RECORDS {
                return Err(InstallStageReconcileError::ScanBatchLimitOutOfBounds {
                    actual_limit: *batch_limit,
                    max_limit: MAX_SCAN_BATCH_RECORDS,
                });
            }
        }
        InstallStageReconcileTarget::SingleKey { execution_key, .. } => {
            let key_scope = execution_key.execution_scope_kind();
            if !is_execution_scope_admitted(
                key_scope,
                admitted_outputs.idempotency_scope,
                admitted_outputs.finality_mode,
            ) {
                return Err(InstallStageReconcileError::TargetScopeNotAdmitted {
                    key_scope,
                    plan_scope: admitted_outputs.idempotency_scope,
                    finality_mode: admitted_outputs.finality_mode,
                });
            }
        }
    }

    Ok(ValidatedPreflight {
        registered_member,
        admitted_outputs,
    })
}

pub(super) fn expected_custody_slot_forms(
    admitted_outputs: &InstallStageOutputForms,
    stage_input_forms: &InstallStageInputForms,
    key_scope: ExecutionIdempotencyScopeKind,
) -> Vec<SingleUseCustodySlotForm> {
    let is_forward_scope = match key_scope {
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => true,
        ExecutionIdempotencyScopeKind::SagaCompensation
        | ExecutionIdempotencyScopeKind::SagaFinalizer => false,
    };
    if !is_forward_scope || admitted_outputs.operating_mode != InstallOperatingMode::FullNetworked {
        return Vec::new();
    }
    match stage_input_forms
        .slots
        .get(&InstallStageInputSlot::OnboardingSecret)
    {
        Some(InstallStageInputSlotForm::OnboardingSecret(desc)) => {
            vec![SingleUseCustodySlotForm::RawWrapper(desc.single_use_form())]
        }
        Some(
            InstallStageInputSlotForm::PlatformContext(_)
            | InstallStageInputSlotForm::ArtifactBundle(_)
            | InstallStageInputSlotForm::StoreRootLayout(_)
            | InstallStageInputSlotForm::ConsentRecord(_)
            | InstallStageInputSlotForm::RedirectConfig(_)
            | InstallStageInputSlotForm::CompositionPlan(_)
            | InstallStageInputSlotForm::UpdateManifest(_)
            | InstallStageInputSlotForm::RepairRequest(_)
            | InstallStageInputSlotForm::UninstallRequest(_),
        )
        | None => Vec::new(),
    }
}

pub(super) const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

pub(super) fn expect_lapsed_records_listed(
    output: IdempotencyStoreOutput,
) -> Result<Box<LapsedRecordsListedResponse>, InstallStageReconcileError> {
    match output {
        IdempotencyStoreOutput::LapsedRecordsListed(listed) => Ok(listed),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(InstallStageReconcileError::UnexpectedStoreResponse {
                expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn expect_stage_resumed_or_replay(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageResumedOrReplayResponse>, InstallStageReconcileError> {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resumed) => Ok(resumed),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(InstallStageReconcileError::UnexpectedStoreResponse {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn expect_stage_outcome_settled(
    output: IdempotencyStoreOutput,
) -> Result<Box<StageOutcomeSettledResponse>, InstallStageReconcileError> {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(InstallStageReconcileError::UnexpectedStoreResponse {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn verify_stage_output_conformance(
    expected_member_id: InstallStageIdentifier,
    admitted_outputs: &InstallStageOutputForms,
    execution_key: ExecutionStageIdempotencyKey,
    reclaimed_fencing_token: FencingToken,
    output: &InstallStageOutput,
) -> Result<(), InstallStageOutputConformanceFailure> {
    let install = &output.install_receipt;
    let ledger = &output.checkpoint_ledger_receipt;
    let envelope = &ledger.settlement_outcome_envelope;

    if install.member_id != expected_member_id {
        return Err(InstallStageOutputConformanceFailure::MemberIdentifierMismatch);
    }
    if install.operation != admitted_outputs.operation
        || ledger.operation != admitted_outputs.operation
    {
        return Err(InstallStageOutputConformanceFailure::OperationMismatch);
    }
    if install.entry_surface != admitted_outputs.entry_surface
        || install.control_surface != admitted_outputs.control_surface
        || install.operating_mode != admitted_outputs.operating_mode
    {
        return Err(InstallStageOutputConformanceFailure::SurfaceOrModeMismatch);
    }
    if ledger.finality_mode != admitted_outputs.finality_mode
        || ledger.crash_repetition != admitted_outputs.crash_repetition
        || ledger.idempotency_scope != execution_key.execution_scope_kind()
    {
        return Err(InstallStageOutputConformanceFailure::FinalityOrScopeMismatch);
    }
    if ledger.authoritative_fencing_token != reclaimed_fencing_token
        || envelope.fencing_token() != reclaimed_fencing_token
    {
        return Err(InstallStageOutputConformanceFailure::FencingTokenMismatch);
    }
    if ledger.outcome_record_version != admitted_outputs.outcome_record_version
        || envelope.record_version() != admitted_outputs.outcome_record_version
    {
        return Err(InstallStageOutputConformanceFailure::OutcomeVersionMismatch);
    }
    let expected_slots: BTreeSet<InstallStageOutputSlot> =
        admitted_outputs.output_slots.keys().copied().collect();
    if output.present_slots() != expected_slots {
        return Err(InstallStageOutputConformanceFailure::OutputSlotSetMismatch);
    }
    match envelope.payload() {
        SettlementOutcomePayload::OutputProducts { slots } => {
            if slots
                .iter()
                .any(|slot| slot.custody_mode() != OutputSlotCustodyMode::PublicMultiUse)
            {
                return Err(InstallStageOutputConformanceFailure::NonPublicMultiUseOutputSlot);
            }
        }
        SettlementOutcomePayload::ObservedSettlement(_) => {}
    }
    if ledger.completed_checkpoints.len() > MAX_COMPLETED_CHECKPOINTS_PER_RUN {
        return Err(InstallStageOutputConformanceFailure::InvalidCheckpointLedger);
    }
    let mut seen_checkpoints = BTreeSet::new();
    for &checkpoint in &ledger.completed_checkpoints {
        if !seen_checkpoints.insert(checkpoint) {
            return Err(InstallStageOutputConformanceFailure::InvalidCheckpointLedger);
        }
    }
    if let Some(InstallStageOutputSlotForm::CheckpointLedgerReceipt(cp_desc)) = admitted_outputs
        .output_slots
        .get(&InstallStageOutputSlot::CheckpointLedgerReceipt)
        && !cp_desc.required_checkpoints.is_subset(&seen_checkpoints)
    {
        return Err(InstallStageOutputConformanceFailure::InvalidCheckpointLedger);
    }
    if install.service_actions_applied.len() > MAX_SERVICE_ACTIONS_PER_RUN {
        return Err(InstallStageOutputConformanceFailure::ServiceActionBoundExceeded);
    }
    if envelope.settled_at_unix_millis() < execution_key.issued_at_unix_millis() {
        return Err(InstallStageOutputConformanceFailure::SettlementPrecedesKeyIssue);
    }
    Ok(())
}
