//! Pre-custody intake acceptance and outer-edge fault helpers for [`super`].

use crate::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreCompositionRefusal,
    IdempotencyStoreOperationSlotForms, accept_idempotency_store_forms,
};
use crate::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    IdempotencyStorePlanParams, SingleUseCustodySlot,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot, PostCustodyMemberErrorParams,
    PreCustodyMemberErrorParams, PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams,
    ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use crate::port::IdempotencyStoreInput;

use super::interface::IdempotencyStoreSubstituteMemberError;

pub(super) use super::intake_validation::{
    custody_slot_conforms_to_receipt, validate_envelope_and_receipts,
};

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

pub(super) fn pre_custody_member_err(
    disposition: IdempotencyStorePreCustodyDisposition,
    operation_kind: IdempotencyStoreOperationKind,
    member_identifier: IdempotencyStoreIdentifier,
    member_error: IdempotencyStoreSubstituteMemberError,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition,
        operation_kind,
        member_identifier: Some(member_identifier),
        source: Box::new(member_error),
        unconsumed_single_use_slots,
    })
}

pub(super) fn post_custody_member_err(
    disposition: IdempotencyStorePostCustodyDisposition,
    operation_kind: IdempotencyStoreOperationKind,
    member_identifier: IdempotencyStoreIdentifier,
    member_error: IdempotencyStoreSubstituteMemberError,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
        disposition,
        operation_kind,
        member_identifier: Some(member_identifier),
        source: Box::new(member_error),
    })
}

pub(super) fn pre_custody_receipt_err(
    member_identifier: IdempotencyStoreIdentifier,
    target: OperationScopedReceiptSlot,
    declaration_error: Option<IdempotencyStoreDeclarationError>,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_receipt_refusal(PreCustodyReceiptRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        member_identifier: Some(member_identifier),
        receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
            ScopedReceiptFormRefusalParams {
                target,
                declaration_error,
            },
        ),
        unconsumed_single_use_slots,
    })
}

pub(super) fn pre_custody_refusal_err(
    operation_kind: IdempotencyStoreOperationKind,
    member_identifier: IdempotencyStoreIdentifier,
    refusal: IdempotencyStorePreCustodyRefusal,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind,
        member_identifier: Some(member_identifier),
        refusal,
        unconsumed_single_use_slots,
    })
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

const fn stage_slot_or_universal(
    operation_kind: IdempotencyStoreOperationKind,
    stage_slot: IdempotencyStoreStageSlotKind,
) -> OperationScopedReceiptSlot {
    match operation_kind {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: stage_slot,
            }
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => OperationScopedReceiptSlot::StageTable {
            stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
            rejected_slot: stage_slot,
        },
        IdempotencyStoreOperationKind::RenewStageLease => OperationScopedReceiptSlot::StageTable {
            stage_operation: IdempotencyStoreStageOperationKind::RenewStageLease,
            rejected_slot: stage_slot,
        },
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                rejected_slot: stage_slot,
            }
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                rejected_slot: stage_slot,
            }
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun
        | IdempotencyStoreOperationKind::ListLapsedRecords
        | IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
            }
        }
    }
}

pub(super) fn accept_intake_forms(
    declaration: &IdempotencyStoreDeclaration,
    plan_params: &IdempotencyStorePlanParams,
    input_form: &IdempotencyStoreInputForm,
) -> Result<IdempotencyStoreOutputForm, OperationScopedReceiptSlot> {
    let operation_kind = input_form.operation_kind();
    let payload = IdempotencyStoreAcceptancePayload {
        input_form: input_form.clone(),
        operation_slots: operation_slots_from_input_form(input_form),
    };
    match accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: plan_params.clone(),
        },
        payload,
    ) {
        Ok(output_form) => Ok(output_form),
        Err(refusal) => {
            let target = match refusal {
                IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder { .. }
                | IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch { .. }
                | IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable { .. } => {
                    OperationScopedReceiptSlot::Universal {
                        operation_kind,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                    }
                }
                IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds { .. }
                | IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds {
                    ..
                } => OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                },
                IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder { .. }
                | IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder { .. } => {
                    OperationScopedReceiptSlot::Universal {
                        operation_kind,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
                    }
                }
                IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds { .. }
                | IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds {
                    ..
                }
                | IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds { .. } => {
                    stage_slot_or_universal(
                        operation_kind,
                        IdempotencyStoreStageSlotKind::InputFingerprintRecord,
                    )
                }
                IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds { .. }
                | IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds {
                    ..
                }
                | IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden { .. }
                | IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch {
                    ..
                }
                | IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch { .. }
                | IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch {
                    ..
                } => stage_slot_or_universal(
                    operation_kind,
                    IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                ),
                IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
                    ..
                }
                | IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch { .. }
                | IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch {
                    ..
                }
                | IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch {
                    ..
                }
                | IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient {
                    ..
                } => stage_slot_or_universal(
                    operation_kind,
                    IdempotencyStoreStageSlotKind::ServiceDeduplicationSlot,
                ),
                IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed { .. } => {
                    stage_slot_or_universal(
                        operation_kind,
                        IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    )
                }
                IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling { .. } => {
                    OperationScopedReceiptSlot::SagaProgressCheckpoint
                }
                IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder { .. }
                | IdempotencyStoreCompositionRefusal::OperationFormSlotMismatch { .. }
                | IdempotencyStoreCompositionRefusal::InputFormSlotDescriptorMismatch { .. }
                | IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds { .. } => {
                    OperationScopedReceiptSlot::Universal {
                        operation_kind,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                    }
                }
            };
            Err(target)
        }
    }
}
