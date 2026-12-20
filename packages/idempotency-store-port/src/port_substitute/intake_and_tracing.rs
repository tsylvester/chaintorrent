//! Pre-custody intake acceptance, outer-edge fault helpers, and direct workspace `tracing` instrumentation for [`super`].

use boundary_wrappers::idempotency_primitives::{ObservedSettlementFactKind, StageIdempotencyKey};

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
use crate::port::{IdempotencyStoreInput, SagaCheckpointTransition};

use super::interface::IdempotencyStoreSubstituteMemberError;

pub(super) use super::intake_validation::{
    custody_slot_conforms_to_receipt, validate_envelope_and_receipts,
};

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

pub(super) fn emit_error_outcome_event(error: &IdempotencyStoreError) {
    let summary = error.instrumentation_summary();
    tracing::warn!(
        duration_millis = 0_u64,
        operation = summary.operation_kind.name(),
        member_identifier = summary
            .member_identifier
            .map_or("none", IdempotencyStoreIdentifier::name),
        disposition = summary.disposition.name(),
        cause_kind = summary.cause_kind.name(),
        refusal_kind = summary
            .refusal_kind
            .map_or("none", crate::error::IdempotencyStoreRefusalKind::name),
        rejected_slot = summary
            .rejected_slot
            .map_or("none", crate::error::IdempotencyStoreSlotKind::name),
        replayed_fact_kind = summary
            .replayed_fact_kind
            .map_or("none", ObservedSettlementFactKind::name),
        deduplication_conflict = ?summary.deduplication_conflict,
        unconsumed_slot_count = summary.unconsumed_slots.len(),
        unconsumed_slots = ?summary.unconsumed_slots,
        has_unconsumed_single_use = error.has_unconsumed_single_use_inputs(),
        "idempotency_store_substitute_outcome_error"
    );
}

pub(super) fn emit_success_outcome_event(output_form: &IdempotencyStoreOutputForm) {
    tracing::debug!(
        duration_millis = 0_u64,
        operation = output_form.operation_kind().name(),
        namespace = output_form.namespace().as_str(),
        "idempotency_store_substitute_outcome_ok"
    );
}

pub(super) fn emit_setting_event(
    setting: &'static str,
    operation_kind: IdempotencyStoreOperationKind,
) {
    tracing::debug!(
        setting = setting,
        operation = operation_kind.name(),
        "idempotency_store_substitute_setting_observed"
    );
}

pub(super) fn emit_acceptance_setting_event(refusal: &IdempotencyStoreCompositionRefusal) {
    match refusal {
        IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds { .. } => {
            tracing::warn!(
                setting = "timing_policy.lease_duration_millis",
                "idempotency_store_substitute_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds { .. } => {
            tracing::warn!(
                setting = "timing_policy.retention_duration_millis",
                "idempotency_store_substitute_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::ScanBatchCountOutOfBounds { .. } => {
            tracing::warn!(
                setting = "declaration.max_scan_batch_records",
                "idempotency_store_substitute_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds { .. } => {
            tracing::warn!(
                setting = "declaration.max_fingerprint_slots",
                "idempotency_store_substitute_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds { .. } => {
            tracing::warn!(
                setting = "declaration.max_single_use_custody_slots",
                "idempotency_store_substitute_setting_bound_reached"
            );
        }
        IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling { .. } => {
            tracing::warn!(
                setting = "declaration.max_saga_compensable_stages",
                "idempotency_store_substitute_setting_bound_reached"
            );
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

pub(super) fn pre_custody_member_err(
    disposition: IdempotencyStorePreCustodyDisposition,
    operation_kind: IdempotencyStoreOperationKind,
    member_identifier: IdempotencyStoreIdentifier,
    member_error: IdempotencyStoreSubstituteMemberError,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    let err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
        disposition,
        operation_kind,
        member_identifier: Some(member_identifier),
        source: Box::new(member_error),
        unconsumed_single_use_slots,
    });
    emit_error_outcome_event(&err);
    err
}

pub(super) fn post_custody_member_err(
    disposition: IdempotencyStorePostCustodyDisposition,
    operation_kind: IdempotencyStoreOperationKind,
    member_identifier: IdempotencyStoreIdentifier,
    member_error: IdempotencyStoreSubstituteMemberError,
) -> IdempotencyStoreError {
    let err = IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
        disposition,
        operation_kind,
        member_identifier: Some(member_identifier),
        source: Box::new(member_error),
    });
    emit_error_outcome_event(&err);
    err
}

pub(super) fn pre_custody_receipt_err(
    member_identifier: IdempotencyStoreIdentifier,
    target: OperationScopedReceiptSlot,
    declaration_error: Option<IdempotencyStoreDeclarationError>,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    let err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        PreCustodyReceiptRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            member_identifier: Some(member_identifier),
            receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                ScopedReceiptFormRefusalParams {
                    target,
                    declaration_error,
                },
            ),
            unconsumed_single_use_slots,
        },
    );
    emit_error_outcome_event(&err);
    err
}

pub(super) fn pre_custody_refusal_err(
    operation_kind: IdempotencyStoreOperationKind,
    member_identifier: IdempotencyStoreIdentifier,
    refusal: IdempotencyStorePreCustodyRefusal,
    unconsumed_single_use_slots: Vec<SingleUseCustodySlot>,
) -> IdempotencyStoreError {
    let err = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind,
        member_identifier: Some(member_identifier),
        refusal,
        unconsumed_single_use_slots,
    });
    emit_error_outcome_event(&err);
    err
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

fn emit_reached_bound_setting_events(
    declaration: &IdempotencyStoreDeclaration,
    input_form: &IdempotencyStoreInputForm,
) {
    let operation_kind = input_form.operation_kind();
    match input_form {
        IdempotencyStoreInputForm::AcquireStageLease {
            fingerprint_slots,
            custody_slots,
            ..
        } => {
            if fingerprint_slots.len() >= declaration.max_fingerprint_slots() {
                emit_setting_event("declaration.max_fingerprint_slots", operation_kind);
            }
            if custody_slots.len() >= declaration.max_single_use_custody_slots() {
                emit_setting_event("declaration.max_single_use_custody_slots", operation_kind);
            }
        }
        IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            claimed_output_slots,
            ..
        } => {
            if claimed_output_slots.len() >= declaration.max_single_use_custody_slots() {
                emit_setting_event("declaration.max_single_use_custody_slots", operation_kind);
            }
        }
        IdempotencyStoreInputForm::CheckpointSagaRun {
            compensable_stage_count,
            ..
        } => {
            if *compensable_stage_count >= declaration.max_saga_compensable_stages() {
                emit_setting_event("declaration.max_saga_compensable_stages", operation_kind);
            }
        }
        IdempotencyStoreInputForm::ResumeStageByKey { .. }
        | IdempotencyStoreInputForm::RenewStageLease { .. }
        | IdempotencyStoreInputForm::SettleStageOutcome { .. }
        | IdempotencyStoreInputForm::ListLapsedRecords { .. }
        | IdempotencyStoreInputForm::PurgeExpiredRecords { .. } => {}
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
        Ok(output_form) => {
            emit_reached_bound_setting_events(declaration, input_form);
            Ok(output_form)
        }
        Err(refusal) => {
            emit_acceptance_setting_event(&refusal);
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
