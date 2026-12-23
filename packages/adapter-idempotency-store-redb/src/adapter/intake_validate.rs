//! Pre-custody request-to-descriptor alignment and borrow-only receipt verification for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, SettlementOutcomePayload,
};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreInputForm, IdempotencyStorePlanParams,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use idempotency_store_port::error::{
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, SagaCheckpointTransition,
};
use protocol_products::credential_forms::IssuanceSecretProductReceiptParams;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdReceiptParams, EntitlementIdReceiptParams,
    IntervalIndexReceiptParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherReceiptParams, SignedIntentReceiptParams,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::RedbIdempotencyStoreDeclaration;

use super::interface::AdapterEnvelopeCheckReturn;

fn custody_slot_conforms(
    declaration: &RedbIdempotencyStoreDeclaration,
    slot: &SingleUseCustodySlot,
    expected_form: SingleUseCustodySlotForm,
) -> bool {
    if slot.slot_form() != expected_form
        || declaration.admits_custody_slot_form(expected_form).is_err()
    {
        return false;
    }
    match slot.borrow_value() {
        SingleUseCustodyValue::RawWrapper(wrapper) => {
            if let SingleUseCustodySlotForm::RawWrapper(f) = expected_form {
                wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form: f })
                    .is_ok()
                    && wrapper.expose_for_custody().is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::DeploymentAllocation(product) => {
            if let SingleUseCustodySlotForm::DeploymentAllocation(f) = expected_form {
                product
                    .decode_receipt(DeploymentIdReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::IssuanceSecret(product) => {
            if let SingleUseCustodySlotForm::IssuanceSecret(f) = expected_form {
                product
                    .decode_receipt(IssuanceSecretProductReceiptParams { accepted_form: f })
                    .is_ok()
                    && product.expose_for_custody().is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::SignedIntent(product) => {
            if let SingleUseCustodySlotForm::SignedIntent(f) = expected_form {
                product
                    .decode_receipt(SignedIntentReceiptParams { accepted_form: f })
                    .is_ok()
                    && product.expose_for_custody().is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::ClaimVoucher(product) => {
            if let SingleUseCustodySlotForm::ClaimVoucher(f) = expected_form {
                product
                    .decode_receipt(ClaimVoucherReceiptParams { accepted_form: f })
                    .is_ok()
                    && product.expose_for_custody().is_ok()
            } else {
                false
            }
        }
    }
}

fn deduplication_conforms(identity: &ServiceDeduplicationIdentity) -> bool {
    match identity {
        ServiceDeduplicationIdentity::ChainIntent {
            chain_id,
            acting_principal,
            ..
        } => {
            let aligned = match (chain_id.namespace(), acting_principal.form_descriptor()) {
                (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::EvmBytes20)
                | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::ProtocolBytes64) => {
                    true
                }
                (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::ProtocolBytes64)
                | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::EvmBytes20) => false,
            };
            aligned
                && acting_principal
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: acting_principal.form_descriptor(),
                    })
                    .is_ok()
        }
        ServiceDeduplicationIdentity::ClaimVoucher {
            verifier_key_id, ..
        } => *verifier_key_id != [0_u8; BYTES64_IDENTIFIER_BYTES],
        ServiceDeduplicationIdentity::KeyRotation {
            acting_principal,
            signer_scheme,
            replay_mode,
            rotation_counter,
            ..
        } => {
            signer_scheme.has_pq_rotation_and_migration_authority()
                && *replay_mode == ReplayKeyingModeIdentifier::RotationCounter
                && *rotation_counter > 0
                && acting_principal
                    .decode_receipt(PrincipalIdReceiptParams {
                        accepted_form: acting_principal.form_descriptor(),
                    })
                    .is_ok()
        }
        ServiceDeduplicationIdentity::RegistryDeployment {
            deployment_id,
            entitlement_id,
            interval_index,
            ..
        } => {
            deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deployment_id.form_descriptor(),
                })
                .is_ok()
                && entitlement_id.as_ref().is_none_or(|ent| {
                    ent.decode_receipt(EntitlementIdReceiptParams {
                        accepted_form: ent.form_descriptor(),
                    })
                    .is_ok()
                })
                && interval_index.as_ref().is_none_or(|iv| {
                    iv.decode_receipt(IntervalIndexReceiptParams {
                        accepted_form: iv.form_descriptor(),
                    })
                    .is_ok()
                })
        }
        ServiceDeduplicationIdentity::MerkleArtifact { .. }
        | ServiceDeduplicationIdentity::HostResource { .. } => true,
    }
}

fn check_ascending_slots(
    stage_operation: IdempotencyStoreStageOperationKind,
    slots: &[SingleUseCustodySlot],
) -> AdapterEnvelopeCheckReturn {
    for pair in slots.windows(2) {
        if let [prev, curr] = pair
            && curr.slot_index() <= prev.slot_index()
        {
            return Err(OperationScopedReceiptSlot::StageTable {
                stage_operation,
                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
            });
        }
    }
    Ok(())
}

/// Validates request-to-descriptor alignment and borrow-only product receipts ahead of consuming any single-use slot.
pub(super) fn validate_envelope_and_receipts(
    declaration: &RedbIdempotencyStoreDeclaration,
    plan_params: &IdempotencyStorePlanParams,
    payload: &IdempotencyStorePayload,
) -> AdapterEnvelopeCheckReturn {
    let op = payload.input_form.operation_kind();
    match (&payload.input_form, &payload.input) {
        (
            IdempotencyStoreInputForm::AcquireStageLease {
                scope_kind,
                fingerprint_slots,
                custody_slots,
                deduplication_form,
                expected_outcome_form,
            },
            IdempotencyStoreInput::AcquireStageLease(req),
        ) => {
            if req.stage_key.scope_kind() != *scope_kind
                || !IdempotencyRecordTableKind::StageLeasesAndOutcomes
                    .admits_scope_kind(req.stage_key.scope_kind())
            {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                });
            }
            if req.input_fingerprint.slot_forms() != *fingerprint_slots {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                    rejected_slot: IdempotencyStoreStageSlotKind::InputFingerprintRecord,
                });
            }
            if req.single_use_custody_inputs.len() != custody_slots.len() {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                });
            }
            check_ascending_slots(
                IdempotencyStoreStageOperationKind::AcquireStageLease,
                &req.single_use_custody_inputs,
            )?;
            for (slot, exp_form) in req
                .single_use_custody_inputs
                .iter()
                .zip(custody_slots.iter())
            {
                if !custody_slot_conforms(declaration, slot, *exp_form) {
                    return Err(OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                    });
                }
            }
            let actual_dedup = req
                .deduplication_identity
                .as_ref()
                .map(ServiceDeduplicationIdentity::form_descriptor);
            if actual_dedup != *deduplication_form
                || !req
                    .deduplication_identity
                    .as_ref()
                    .is_none_or(deduplication_conforms)
            {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                    rejected_slot: IdempotencyStoreStageSlotKind::ServiceDeduplicationSlot,
                });
            }
            if req.expected_outcome_form != *expected_outcome_form {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                    rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                });
            }
            Ok(())
        }
        (
            IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind,
                expected_outcome_form,
                ..
            },
            IdempotencyStoreInput::ResumeStageByKey(req),
        ) => {
            if req.stage_key.scope_kind() != *scope_kind
                || !IdempotencyRecordTableKind::StageLeasesAndOutcomes
                    .admits_scope_kind(req.stage_key.scope_kind())
            {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                });
            }
            if let Some(req_form) = &req.expected_outcome_form
                && req_form != expected_outcome_form
            {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
                    rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                });
            }
            Ok(())
        }
        (
            IdempotencyStoreInputForm::RenewStageLease { scope_kind },
            IdempotencyStoreInput::RenewStageLease(req),
        ) => {
            if req.stage_key.scope_kind() != *scope_kind
                || !IdempotencyRecordTableKind::StageLeasesAndOutcomes
                    .admits_scope_kind(req.stage_key.scope_kind())
            {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                });
            }
            Ok(())
        }
        (
            IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind,
                record_version,
                outcome_form,
                observed_fact_kind,
            },
            IdempotencyStoreInput::SettleStageOutcome(req),
        ) => {
            let record_scope = req.outcome_record.stage_key().scope_kind();
            if record_scope != *scope_kind
                || !IdempotencyRecordTableKind::StageLeasesAndOutcomes
                    .admits_scope_kind(record_scope)
            {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                });
            }
            if req.outcome_record.namespace() != plan_params.namespace() {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
                });
            }
            let actual_fact: Option<ObservedSettlementFactKind> =
                match req.outcome_record.envelope().payload() {
                    SettlementOutcomePayload::OutputProducts { .. } => None,
                    SettlementOutcomePayload::ObservedSettlement(obs) => Some(obs.fact_kind()),
                };
            if req.fencing_token != req.outcome_record.fencing_token()
                || req.outcome_record.record_version() != *record_version
                || !req.outcome_record.matches_form(outcome_form)
                || actual_fact != *observed_fact_kind
                || !req
                    .outcome_record
                    .deduplication_identity()
                    .is_none_or(deduplication_conforms)
            {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                    rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                });
            }
            let expected_outputs: Vec<(u16, SingleUseCustodySlotForm)> = req
                .outcome_record
                .output_slot_declarations()
                .iter()
                .filter_map(|decl| {
                    decl.single_use_custody_form()
                        .map(|form| (decl.slot_index(), form))
                })
                .collect();
            if req.single_use_output_custody.len() != expected_outputs.len() {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                });
            }
            check_ascending_slots(
                IdempotencyStoreStageOperationKind::SettleStageOutcome,
                &req.single_use_output_custody,
            )?;
            for (slot, (exp_idx, exp_form)) in req
                .single_use_output_custody
                .iter()
                .zip(expected_outputs.iter())
            {
                if slot.slot_index() != *exp_idx
                    || !custody_slot_conforms(declaration, slot, *exp_form)
                {
                    return Err(OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                        rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                    });
                }
            }
            Ok(())
        }
        (
            IdempotencyStoreInputForm::ClaimSingleUseOutputs {
                scope_kind,
                claimed_output_slots,
            },
            IdempotencyStoreInput::ClaimSingleUseOutputs(req),
        ) => {
            if req.stage_key.scope_kind() != *scope_kind
                || !IdempotencyRecordTableKind::StageLeasesAndOutcomes
                    .admits_scope_kind(req.stage_key.scope_kind())
            {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                });
            }
            if req.requested_slots.len() != claimed_output_slots.len() {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                });
            }
            for pair in req.requested_slots.windows(2) {
                if let [prev, curr] = pair
                    && curr.slot_index() <= prev.slot_index()
                {
                    return Err(OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                        rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                    });
                }
            }
            let forms_match = req
                .requested_slots
                .iter()
                .zip(claimed_output_slots.iter())
                .all(|(decl, exp_form)| {
                    decl.custody_mode().is_single_use()
                        && OutcomeOutputSlotDeclaration::single_use_custody_form(decl)
                            == Some(*exp_form)
                });
            if !forms_match {
                return Err(OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                });
            }
            Ok(())
        }
        (
            IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind,
                record_version,
                compensable_stage_count,
            },
            IdempotencyStoreInput::CheckpointSagaRun(req),
        ) => match &req.transition {
            SagaCheckpointTransition::InitialGrant(record)
            | SagaCheckpointTransition::FencedUpdate(record) => {
                let run_scope = record.run_key().scope_kind();
                if run_scope != *scope_kind
                    || !IdempotencyRecordTableKind::SagaRuns.admits_scope_kind(run_scope)
                {
                    return Err(OperationScopedReceiptSlot::Universal {
                        operation_kind: op,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                    });
                }
                if record.namespace() != plan_params.namespace() {
                    return Err(OperationScopedReceiptSlot::Universal {
                        operation_kind: op,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
                    });
                }
                if record.record_version() != *record_version
                    || record.compensable_stages().len() != usize::from(*compensable_stage_count)
                {
                    return Err(OperationScopedReceiptSlot::SagaProgressCheckpoint);
                }
                Ok(())
            }
            SagaCheckpointTransition::ReclaimLapsed { run_key } => {
                if run_key.scope_kind() != *scope_kind
                    || !IdempotencyRecordTableKind::SagaRuns.admits_scope_kind(run_key.scope_kind())
                {
                    return Err(OperationScopedReceiptSlot::Universal {
                        operation_kind: op,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                    });
                }
                Ok(())
            }
        },
        (
            IdempotencyStoreInputForm::ListLapsedRecords {
                table_kind,
                max_records,
            },
            IdempotencyStoreInput::ListLapsedRecords(req),
        ) => {
            if req.table_kind != *table_kind
                || req
                    .resume_after_key
                    .is_some_and(|k| !req.table_kind.admits_scope_kind(k.scope_kind()))
            {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                });
            }
            if req.batch_limit != *max_records {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                });
            }
            Ok(())
        }
        (
            IdempotencyStoreInputForm::PurgeExpiredRecords {
                table_kind,
                max_records,
            },
            IdempotencyStoreInput::PurgeExpiredRecords(req),
        ) => {
            if req.table_kind != *table_kind {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                });
            }
            if req.batch_limit != *max_records {
                return Err(OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                });
            }
            Ok(())
        }
        (
            IdempotencyStoreInputForm::AcquireStageLease { .. }
            | IdempotencyStoreInputForm::ResumeStageByKey { .. }
            | IdempotencyStoreInputForm::RenewStageLease { .. }
            | IdempotencyStoreInputForm::SettleStageOutcome { .. }
            | IdempotencyStoreInputForm::ClaimSingleUseOutputs { .. }
            | IdempotencyStoreInputForm::CheckpointSagaRun { .. }
            | IdempotencyStoreInputForm::ListLapsedRecords { .. }
            | IdempotencyStoreInputForm::PurgeExpiredRecords { .. },
            IdempotencyStoreInput::AcquireStageLease(_)
            | IdempotencyStoreInput::ResumeStageByKey(_)
            | IdempotencyStoreInput::RenewStageLease(_)
            | IdempotencyStoreInput::SettleStageOutcome(_)
            | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
            | IdempotencyStoreInput::CheckpointSagaRun(_)
            | IdempotencyStoreInput::ListLapsedRecords(_)
            | IdempotencyStoreInput::PurgeExpiredRecords(_),
        ) => Err(OperationScopedReceiptSlot::Universal {
            operation_kind: op,
            rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
        }),
    }
}
