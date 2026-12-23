//! Pre-custody receipt acceptance and slot extraction helpers for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use idempotency_store_port::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreCompositionRefusal,
    IdempotencyStoreOperationSlotForms, accept_idempotency_store_forms,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, SingleUseCustodySlot,
};
use idempotency_store_port::error::{
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
};
use idempotency_store_port::port::{IdempotencyStoreInput, SagaCheckpointTransition};

use crate::declaration::RedbIdempotencyStoreDeclaration;
use crate::settings::RedbSettingKey;

use super::inner_ports::emit_setting_event;
use super::interface::AdapterOutputFormReturn;

pub(super) fn extract_payload_run_key(
    input: &IdempotencyStoreInput,
) -> Option<StageIdempotencyKey> {
    match input {
        IdempotencyStoreInput::AcquireStageLease(req) => Some(req.stage_key),
        IdempotencyStoreInput::ResumeStageByKey(req) => Some(req.stage_key),
        IdempotencyStoreInput::RenewStageLease(req) => Some(req.stage_key),
        IdempotencyStoreInput::SettleStageOutcome(req) => Some(req.outcome_record.stage_key()),
        IdempotencyStoreInput::ClaimSingleUseOutputs(req) => Some(req.stage_key),
        IdempotencyStoreInput::CheckpointSagaRun(req) => match &req.transition {
            SagaCheckpointTransition::InitialGrant(record)
            | SagaCheckpointTransition::FencedUpdate(record) => Some(record.run_key()),
            SagaCheckpointTransition::ReclaimLapsed { run_key } => Some(*run_key),
        },
        IdempotencyStoreInput::ListLapsedRecords(req) => req.resume_after_key,
        IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
    }
}

pub(super) fn extract_unconsumed_single_use_slots(
    input: IdempotencyStoreInput,
) -> Vec<SingleUseCustodySlot> {
    match input {
        IdempotencyStoreInput::AcquireStageLease(req) => req.single_use_custody_inputs,
        IdempotencyStoreInput::SettleStageOutcome(req) => req.single_use_output_custody,
        IdempotencyStoreInput::ResumeStageByKey(_)
        | IdempotencyStoreInput::RenewStageLease(_)
        | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
        | IdempotencyStoreInput::CheckpointSagaRun(_)
        | IdempotencyStoreInput::ListLapsedRecords(_)
        | IdempotencyStoreInput::PurgeExpiredRecords(_) => Vec::new(),
    }
}

fn operation_slots_from_input_form(
    input_form: &IdempotencyStoreInputForm,
) -> IdempotencyStoreOperationSlotForms {
    match input_form {
        IdempotencyStoreInputForm::AcquireStageLease {
            scope_kind,
            fingerprint_slots,
            custody_slots,
            deduplication_form,
            expected_outcome_form,
        } => IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: *scope_kind,
            fingerprint_slots: fingerprint_slots.clone(),
            custody_slots: custody_slots.clone(),
            deduplication_form: *deduplication_form,
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind,
            custodied_input_slots,
            expected_outcome_form,
        } => IdempotencyStoreOperationSlotForms::ResumeStageByKey {
            scope_kind: *scope_kind,
            custodied_input_slots: custodied_input_slots.clone(),
            expected_outcome_form: expected_outcome_form.clone(),
        },
        IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
            IdempotencyStoreOperationSlotForms::RenewStageLease {
                scope_kind: *scope_kind,
            }
        }
        IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind,
            record_version,
            outcome_form,
            observed_fact_kind,
        } => IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: *scope_kind,
            record_version: *record_version,
            outcome_form: outcome_form.clone(),
            observed_fact_kind: *observed_fact_kind,
        },
        IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            scope_kind,
            claimed_output_slots,
        } => IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
            scope_kind: *scope_kind,
            claimed_output_slots: claimed_output_slots.clone(),
        },
        IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind,
            record_version,
            compensable_stage_count,
        } => IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            scope_kind: *scope_kind,
            record_version: *record_version,
            compensable_stage_count: *compensable_stage_count,
        },
        IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind,
            max_records,
        } => IdempotencyStoreOperationSlotForms::ListLapsedRecords {
            table_kind: *table_kind,
            max_records: *max_records,
        },
        IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind,
            max_records,
        } => IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
            table_kind: *table_kind,
            max_records: *max_records,
        },
    }
}

fn emit_acceptance_setting_event(
    refusal: &IdempotencyStoreCompositionRefusal,
    operation_kind: IdempotencyStoreOperationKind,
    table_kind: IdempotencyRecordTableKind,
) {
    match refusal {
        IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds { .. } => {
            emit_setting_event("lease_duration_millis", operation_kind, table_kind);
        }
        IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds { .. } => {
            emit_setting_event("retention_duration_millis", operation_kind, table_kind);
        }
        IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds { .. } => {
            emit_setting_event(
                RedbSettingKey::MaxScanBatchRecords.name(),
                operation_kind,
                table_kind,
            );
        }
        IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds { .. } => {
            emit_setting_event("max_fingerprint_slots", operation_kind, table_kind);
        }
        IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds { .. } => {
            emit_setting_event("max_single_use_custody_slots", operation_kind, table_kind);
        }
        IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling { .. } => {
            emit_setting_event("max_saga_compensable_stages", operation_kind, table_kind);
        }
        IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder { .. }
        | IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder { .. }
        | IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable { .. }
        | IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch { .. }
        | IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden { .. }
        | IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch { .. }
        | IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
            ..
        }
        | IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient { .. }
        | IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed { .. } => {}
    }
}

fn refusal_to_scoped_slot(
    refusal: &IdempotencyStoreCompositionRefusal,
    operation_kind: IdempotencyStoreOperationKind,
) -> OperationScopedReceiptSlot {
    match refusal {
        IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds { .. }
        | IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
            }
        }
        IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
            }
        }
        IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling { .. } => {
            OperationScopedReceiptSlot::SagaProgressCheckpoint
        }
        IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder { .. }
        | IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch { .. }
        | IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden { .. }
        | IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch { .. }
        | IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
            ..
        }
        | IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient { .. }
        | IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
            }
        }
    }
}

/// Runs `accept_idempotency_store_forms` over the adapter's member declaration and holder plan parameters.
pub(super) fn accept_intake_forms(
    declaration: &RedbIdempotencyStoreDeclaration,
    plan_params: &IdempotencyStorePlanParams,
    input_form: &IdempotencyStoreInputForm,
) -> AdapterOutputFormReturn {
    let op = input_form.operation_kind();
    let table_kind = input_form.target_table_kind();
    accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: declaration.member_declaration().clone(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreAcceptancePayload {
            input_form: input_form.clone(),
            operation_slots: operation_slots_from_input_form(input_form),
        },
    )
    .map_err(|refusal| {
        emit_acceptance_setting_event(&refusal, op, table_kind);
        refusal_to_scoped_slot(&refusal, op)
    })
}
