//! Metadata-only `Debug` implementations and inner async dispatch state machine for [`super::call_idempotency_store`].

use std::fmt::{Debug, Formatter};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

use crate::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreCompositionRefusal,
    IdempotencyStoreOperationSlotForms, accept_idempotency_store_forms,
};
use crate::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
    InputFingerprintSlotForm,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PostCustodyEmittedOutputRefusalParams, PreCustodyReceiptRefusalErrorParams,
    PreCustodyRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use crate::port::{IdempotencyStoreOutput, IdempotencyStorePortParams};

use super::envelope_validation::{extract_unconsumed_single_use_slots, validate_request_envelope};
use super::interface::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    IdempotencyStoreFamilyReturn, IdempotencyStoreRegisteredMember,
};

impl Debug for IdempotencyStoreRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreRegisteredMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for IdempotencyStoreCallPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreCallPayload")
            .field("execution_context", &self.execution_context)
            .field("operation_slots", &self.operation_slots)
            .field("store_payload", &self.store_payload)
            .finish()
    }
}

const fn emitted_output_operation(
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

const fn emitted_output_form(output: &IdempotencyStoreOutput) -> &IdempotencyStoreOutputForm {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(r) => &r.output_form,
        IdempotencyStoreOutput::StageResumedOrReplay(r) => &r.output_form,
        IdempotencyStoreOutput::StageLeaseRenewed(r) => &r.output_form,
        IdempotencyStoreOutput::StageOutcomeSettled(r) => &r.output_form,
        IdempotencyStoreOutput::SingleUseOutputsClaimed(r) => &r.output_form,
        IdempotencyStoreOutput::SagaRunCheckpointed(r) => &r.output_form,
        IdempotencyStoreOutput::LapsedRecordsListed(r) => &r.output_form,
        IdempotencyStoreOutput::ExpiredRecordsPurged(r) => &r.output_form,
    }
}

const fn post_custody_disposition_for_operation(
    operation_kind: IdempotencyStoreOperationKind,
) -> IdempotencyStorePostCustodyDisposition {
    match operation_kind {
        IdempotencyStoreOperationKind::SettleStageOutcome
        | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        | IdempotencyStoreOperationKind::PurgeExpiredRecords => {
            IdempotencyStorePostCustodyDisposition::SettledPostEffect
        }
        IdempotencyStoreOperationKind::AcquireStageLease
        | IdempotencyStoreOperationKind::ResumeStageByKey
        | IdempotencyStoreOperationKind::RenewStageLease
        | IdempotencyStoreOperationKind::CheckpointSagaRun
        | IdempotencyStoreOperationKind::ListLapsedRecords => {
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight
        }
    }
}

const fn to_stage_operation_kind(
    operation_kind: IdempotencyStoreOperationKind,
) -> Option<IdempotencyStoreStageOperationKind> {
    match operation_kind {
        IdempotencyStoreOperationKind::AcquireStageLease => {
            Some(IdempotencyStoreStageOperationKind::AcquireStageLease)
        }
        IdempotencyStoreOperationKind::ResumeStageByKey => {
            Some(IdempotencyStoreStageOperationKind::ResumeStageByKey)
        }
        IdempotencyStoreOperationKind::RenewStageLease => {
            Some(IdempotencyStoreStageOperationKind::RenewStageLease)
        }
        IdempotencyStoreOperationKind::SettleStageOutcome => {
            Some(IdempotencyStoreStageOperationKind::SettleStageOutcome)
        }
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs => {
            Some(IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs)
        }
        IdempotencyStoreOperationKind::CheckpointSagaRun
        | IdempotencyStoreOperationKind::ListLapsedRecords
        | IdempotencyStoreOperationKind::PurgeExpiredRecords => None,
    }
}

const fn stage_slot_or_input_form(
    operation_kind: IdempotencyStoreOperationKind,
    stage_slot: IdempotencyStoreStageSlotKind,
) -> OperationScopedReceiptSlot {
    match to_stage_operation_kind(operation_kind) {
        Some(stage_operation) => OperationScopedReceiptSlot::StageTable {
            stage_operation,
            rejected_slot: stage_slot,
        },
        None => OperationScopedReceiptSlot::Universal {
            operation_kind,
            rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
        },
    }
}

fn map_composition_refusal_to_scoped_slot(
    operation_kind: IdempotencyStoreOperationKind,
    operation_slots: &IdempotencyStoreOperationSlotForms,
    refusal: &IdempotencyStoreCompositionRefusal,
) -> OperationScopedReceiptSlot {
    match refusal {
        IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TargetTableSlotMismatch { .. }
        | IdempotencyStoreCompositionRefusal::ScopeKindNotAdmittedByTable { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
            }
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
        IdempotencyStoreCompositionRefusal::LeaseDurationOutsideMemberBounds { .. }
        | IdempotencyStoreCompositionRefusal::RetentionDurationOutsideMemberBounds { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
            }
        }
        IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder { .. }
        | IdempotencyStoreCompositionRefusal::TableNotAdmittedForHolder { .. } => {
            OperationScopedReceiptSlot::Universal {
                operation_kind,
                rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
            }
        }
        IdempotencyStoreCompositionRefusal::FingerprintSlotCountOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::PublicFingerprintCeilingOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::SecretSlotByteLengthOutOfBounds { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::InputFingerprintRecord,
            )
        }
        IdempotencyStoreCompositionRefusal::SingleUseSlotByteLengthOutOfBounds {
            slot_index,
            single_use_form,
            ..
        } => {
            let from_fingerprint = match operation_slots {
                IdempotencyStoreOperationSlotForms::AcquireStageLease {
                    fingerprint_slots, ..
                } => matches!(
                    fingerprint_slots.get(*slot_index),
                    Some(InputFingerprintSlotForm::SingleUseWrapperDigest {
                        single_use_form: fp_form,
                    }) if fp_form == single_use_form
                ),
                IdempotencyStoreOperationSlotForms::ResumeStageByKey { .. }
                | IdempotencyStoreOperationSlotForms::RenewStageLease { .. }
                | IdempotencyStoreOperationSlotForms::SettleStageOutcome { .. }
                | IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs { .. }
                | IdempotencyStoreOperationSlotForms::CheckpointSagaRun { .. }
                | IdempotencyStoreOperationSlotForms::ListLapsedRecords { .. }
                | IdempotencyStoreOperationSlotForms::PurgeExpiredRecords { .. } => false,
            };
            if from_fingerprint {
                stage_slot_or_input_form(
                    operation_kind,
                    IdempotencyStoreStageSlotKind::InputFingerprintRecord,
                )
            } else {
                stage_slot_or_input_form(
                    operation_kind,
                    IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                )
            }
        }
        IdempotencyStoreCompositionRefusal::CustodySlotCountOutOfBounds { .. }
        | IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden { .. }
        | IdempotencyStoreCompositionRefusal::IssuanceCustodyIdentityScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::RawCustodySingleUseScopeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::CrossChainCustodyPrincipalMismatch { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
            )
        }
        IdempotencyStoreCompositionRefusal::NonAuthoritativeRotationDeduplicationScheme {
            ..
        }
        | IdempotencyStoreCompositionRefusal::ArtifactCommitmentSchemeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationReplayKeyingModeMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeduplicationPrincipalFormMismatch { .. }
        | IdempotencyStoreCompositionRefusal::DeploymentSettlementTierInsufficient { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::ServiceDeduplicationSlot,
            )
        }
        IdempotencyStoreCompositionRefusal::ObservedSettlementFactDisallowed { .. } => {
            stage_slot_or_input_form(
                operation_kind,
                IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
            )
        }
        IdempotencyStoreCompositionRefusal::SagaStageCountExceedsMemberCeiling { .. } => {
            if operation_kind == IdempotencyStoreOperationKind::CheckpointSagaRun {
                OperationScopedReceiptSlot::SagaProgressCheckpoint
            } else {
                OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                }
            }
        }
    }
}

pub(super) async fn execute_idempotency_store_call(
    deps: &IdempotencyStoreCallDeps,
    params: IdempotencyStoreCallParams,
    payload: IdempotencyStoreCallPayload,
) -> IdempotencyStoreFamilyReturn {
    let operation_kind = payload.store_payload.input_form.operation_kind();
    let registered_member = match deps.members.get(&params.identifier) {
        Some(member) if member.declaration.identifier() == params.identifier => member,
        Some(_) | None => {
            let unconsumed_single_use_slots =
                extract_unconsumed_single_use_slots(payload.store_payload.input);
            let error =
                IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind,
                    member_identifier: Some(params.identifier),
                    refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_single_use_slots,
                });
            return Err(error);
        }
    };

    let call_started_at_unix_millis = payload.execution_context.call_started_at_unix_millis;
    if call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        let receipt_refusal =
            ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                target: OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                },
                declaration_error: Some(
                    IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
                ),
            });
        let unconsumed_single_use_slots =
            extract_unconsumed_single_use_slots(payload.store_payload.input);
        let error = IdempotencyStoreError::from_pre_custody_receipt_refusal(
            PreCustodyReceiptRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                member_identifier: Some(params.identifier),
                receipt_refusal,
                unconsumed_single_use_slots,
            },
        );
        return Err(error);
    }

    let expected_output_form = match accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: registered_member.declaration.clone(),
            plan_params: params.plan_params.clone(),
        },
        IdempotencyStoreAcceptancePayload {
            input_form: payload.store_payload.input_form.clone(),
            operation_slots: payload.operation_slots.clone(),
        },
    ) {
        Ok(output_form) => output_form,
        Err(composition_refusal) => {
            let target = map_composition_refusal_to_scoped_slot(
                operation_kind,
                &payload.operation_slots,
                &composition_refusal,
            );
            let receipt_refusal =
                ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                    target,
                    declaration_error: None,
                });
            let unconsumed_single_use_slots =
                extract_unconsumed_single_use_slots(payload.store_payload.input);
            let error = IdempotencyStoreError::from_pre_custody_receipt_refusal(
                PreCustodyReceiptRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    member_identifier: Some(params.identifier),
                    receipt_refusal,
                    unconsumed_single_use_slots,
                },
            );
            return Err(error);
        }
    };

    if let Err(mismatched_slot) =
        validate_request_envelope(&params.plan_params, &payload.store_payload)
    {
        let receipt_refusal =
            ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                target: mismatched_slot,
                declaration_error: None,
            });
        let unconsumed_single_use_slots =
            extract_unconsumed_single_use_slots(payload.store_payload.input);
        let error = IdempotencyStoreError::from_pre_custody_receipt_refusal(
            PreCustodyReceiptRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                member_identifier: Some(params.identifier),
                receipt_refusal,
                unconsumed_single_use_slots,
            },
        );
        return Err(error);
    }

    let port_outcome = registered_member
        .port
        .invoke(
            IdempotencyStorePortParams {
                plan_params: params.plan_params,
            },
            payload.store_payload,
        )
        .await;

    match port_outcome {
        Err(port_error) => Err(port_error),
        Ok(output) => {
            let arm_operation = emitted_output_operation(&output);
            let actual_output_form = emitted_output_form(&output);
            if arm_operation != expected_output_form.operation_kind()
                || *actual_output_form != expected_output_form
            {
                let expected_operation = expected_output_form.operation_kind();
                let error = IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                    PostCustodyEmittedOutputRefusalParams {
                        disposition: post_custody_disposition_for_operation(expected_operation),
                        operation_kind: expected_operation,
                        member_identifier: Some(params.identifier),
                        declaration_error: None,
                    },
                );
                return Err(error);
            }
            Ok(output)
        }
    }
}
