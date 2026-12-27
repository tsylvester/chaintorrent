//! Data-only stage settlement (`SettleStageOutcome`) and canonical witness/fact encoding for [`super::idempotency_bridge`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreOperationKind,
    CredentialStoreOperationPlan, CredentialStoreStagePlanParams, SingleSlotOperationPlan,
    SlotTransitionOperationPlan, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
};
use credential_store_port::port::{
    CredentialStoreOutput, CredentialStoreSlotObservation, CredentialStoreSlotPresence,
    CredentialStoreSlotReceipt, SingleSlotIrreversibleOperationKind,
    SingleSlotIrreversibleReceiptParams, SlotTransitionOperationKind, SlotTransitionReceiptParams,
};
use credential_store_port::reconcile::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH,
    OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH, SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    SettleStageOutcomeRequest, SettledStageReplay, StageOutcomeSettledResponse,
};

use crate::declaration::MEMBER_IDENTIFIER;
use crate::error::LinuxSecretServiceBackendFailureKind;

use super::idempotency_bridge::{
    extract_recovered_wrapping_key, map_idempotency_store_error, post_custody_backend_error,
};
use super::interface::{InternalInvokeResult, LinuxSecretServiceAdapter};

pub(super) struct ExpectedPublicOutcomeForm {
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) fn expected_public_outcome_form(
    record_version: SettlementOutcomeRecordVersion,
) -> ExpectedPublicOutcomeForm {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: record_version,
            output_slot: slot_declaration,
        });
    ExpectedPublicOutcomeForm {
        slot_declaration,
        outcome_form,
    }
}

pub(super) fn build_irreversible_output(
    stage_plan_params: &CredentialStoreStagePlanParams,
    settled_fencing_token: FencingToken,
) -> CredentialStoreOutput {
    let holder_principal = stage_plan_params.holder_principal().clone();
    match stage_plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(single) => {
            let (operation, target_slot_id, wrapping_key_width) = match single {
                SingleSlotOperationPlan::StoreWrappingKey {
                    target_slot_id,
                    expected_width,
                    ..
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::FinalizeWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::FinalizeWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::CompensateWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::CompensateWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::LoadWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
            };
            CredentialStoreOutput::new_single_slot_irreversible(
                SingleSlotIrreversibleReceiptParams {
                    member_identifier: MEMBER_IDENTIFIER,
                    holder_principal,
                    operation,
                    target_slot_id,
                    wrapping_key_width,
                    settled_fencing_token,
                },
            )
        }
        CredentialStoreOperationPlan::SlotTransition(transition) => {
            let (operation, slot_pair, wrapping_key_width) = match transition {
                SlotTransitionOperationPlan::RotateWrappingKey {
                    slot_pair,
                    expected_width,
                    ..
                } => (
                    SlotTransitionOperationKind::RotateWrappingKey,
                    slot_pair,
                    expected_width,
                ),
                SlotTransitionOperationPlan::RetireWrappingKey {
                    slot_pair,
                    expected_width,
                } => (
                    SlotTransitionOperationKind::RetireWrappingKey,
                    slot_pair,
                    expected_width,
                ),
            };
            CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
                member_identifier: MEMBER_IDENTIFIER,
                holder_principal,
                operation,
                slot_pair,
                wrapping_key_width,
                settled_fencing_token,
            })
        }
    }
}

pub(super) fn verify_and_build_settled_replay(
    declaration: &CredentialStoreDeclaration,
    stage_plan_params: &CredentialStoreStagePlanParams,
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
    settled_replay: &SettledStageReplay,
) -> InternalInvokeResult {
    let record_version = settled_replay.outcome_record.record_version();
    let settled_fencing_token = settled_replay.outcome_record.fencing_token();
    if !declaration
        .supported_outcome_record_versions()
        .contains(&record_version)
        || !settled_replay
            .outcome_record
            .matches_form(expected_outcome_form)
    {
        return Err(post_custody_backend_error(
            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            stage_plan_params.operation_kind(),
            LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
            Some(stage_plan_params.primary_target_slot_id()),
            Some(settled_fencing_token),
        ));
    }
    Ok(build_irreversible_output(
        stage_plan_params,
        settled_fencing_token,
    ))
}

pub(super) struct SettleOutputProductsInput<'a> {
    pub(super) adapter: &'a LinuxSecretServiceAdapter,
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) granted_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn submit_settle_output_products(
    input: SettleOutputProductsInput<'_>,
) -> InternalInvokeResult {
    let operation_kind = input.stage_plan_params.operation_kind();
    let target_slot_id = input.stage_plan_params.primary_target_slot_id();
    let corrupted_err = || {
        post_custody_backend_error(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
            Some(target_slot_id),
            Some(input.active_fencing_token),
        )
    };
    let output = build_irreversible_output(input.stage_plan_params, input.active_fencing_token);
    let witness_bytes = encode_settled_slot_receipt_witness(
        input.adapter.outcome_record_version,
        output.slot_receipt(),
        input.active_fencing_token,
    );
    let settled_at_unix_millis = input
        .stage_key
        .issued_at_unix_millis()
        .max(input.granted_at_unix_millis);
    let settled_slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: witness_bytes,
    })
    .map_err(|_| corrupted_err())?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: input.adapter.outcome_record_version,
        fencing_token: input.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|_| corrupted_err())?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input
                .adapter
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: input.stage_key,
            input_fingerprint: input.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![input.slot_declaration],
        })
        .map_err(|_| corrupted_err())?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: input.stage_key.scope_kind(),
        record_version: input.adapter.outcome_record_version,
        outcome_form: input.expected_outcome_form,
        observed_fact_kind: None,
    };
    let _settled = submit_settle_raw(
        input.adapter,
        input.stage_key,
        settled_at_unix_millis,
        operation_kind,
        input.active_fencing_token,
        operation_slots,
        outcome_record,
    )
    .await?;
    Ok(output)
}

pub(super) struct SettleNoEffectInput<'a> {
    pub(super) adapter: &'a LinuxSecretServiceAdapter,
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) granted_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: &'a InputFingerprintRecord,
    pub(super) observation: CredentialStoreSlotObservation,
}

pub(super) async fn submit_settle_no_effect(
    input: SettleNoEffectInput<'_>,
) -> Result<CredentialStoreUnconsumedInputs, Box<CredentialStoreError>> {
    let operation_kind = input.stage_plan_params.operation_kind();
    let target_slot_id = input.stage_plan_params.primary_target_slot_id();
    let corrupted_err = || {
        post_custody_backend_error(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
            Some(target_slot_id),
            Some(input.active_fencing_token),
        )
    };
    let settled_at_unix_millis = input
        .stage_key
        .issued_at_unix_millis()
        .max(input.granted_at_unix_millis);
    let fact_bytes = encode_observed_slot_fact(
        input.adapter.outcome_record_version,
        MEMBER_IDENTIFIER,
        operation_kind,
        target_slot_id,
        input.observation,
    );
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        observed_at_unix_millis: settled_at_unix_millis,
        observed_fact_bytes: fact_bytes,
    })
    .map_err(|_| corrupted_err())?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: input.adapter.outcome_record_version,
        fencing_token: input.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(|_| corrupted_err())?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: input
                .adapter
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: input.stage_key,
            input_fingerprint: input.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|_| corrupted_err())?;
    let observed_outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: input.adapter.outcome_record_version,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: input.stage_key.scope_kind(),
        record_version: input.adapter.outcome_record_version,
        outcome_form: observed_outcome_form,
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
    };
    let settled = submit_settle_raw(
        input.adapter,
        input.stage_key,
        settled_at_unix_millis,
        operation_kind,
        input.active_fencing_token,
        operation_slots,
        outcome_record,
    )
    .await?;
    Ok(extract_recovered_wrapping_key(
        settled.released_unconsumed_inputs,
    ))
}

async fn submit_settle_raw(
    adapter: &LinuxSecretServiceAdapter,
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    operation_kind: CredentialStoreOperationKind,
    fencing_token: FencingToken,
    operation_slots: IdempotencyStoreOperationSlotForms,
    outcome_record: IdempotencyOutcomeRecord,
) -> Result<Box<StageOutcomeSettledResponse>, Box<CredentialStoreError>> {
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &adapter.idempotency_store_deps,
        adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| map_idempotency_store_error(operation_kind, err, true))?;

    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => Ok(resp),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(post_custody_backend_error(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            LinuxSecretServiceBackendFailureKind::ProtocolTransportError,
            None,
            Some(fencing_token),
        )),
    }
}

fn encode_settled_slot_receipt_witness(
    record_version: SettlementOutcomeRecordVersion,
    receipt: &CredentialStoreSlotReceipt,
    settled_fencing_token: FencingToken,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SETTLED_SLOT_RECEIPT_WITNESS_BYTE_LENGTH);
    bytes.push(record_version.tag());
    bytes.push(receipt.member_identifier().tag());
    bytes.push(receipt.operation_kind().tag());
    bytes.push(receipt.slot_subject().kind().tag());
    bytes.push(receipt.wrapping_key_width().tag());
    bytes.push(receipt.resulting_slot_state().tag());
    bytes.push(receipt.outcome_custody_mode().tag());
    bytes.extend_from_slice(&settled_fencing_token.sequence().to_le_bytes());
    bytes.extend_from_slice(receipt.primary_target_slot_id().as_bytes());
    match receipt.related_slot_id() {
        Some(related_slot_id) => {
            bytes.push(2_u8);
            bytes.extend_from_slice(related_slot_id.as_bytes());
        }
        None => {
            bytes.push(1_u8);
            bytes.extend_from_slice(&[0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]);
        }
    }
    bytes
}

fn encode_observed_slot_fact(
    record_version: SettlementOutcomeRecordVersion,
    member_identifier: CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
    target_slot_id: WrappingKeySlotId,
    observation: CredentialStoreSlotObservation,
) -> Vec<u8> {
    match observation {
        CredentialStoreSlotObservation::Absent => {
            let mut bytes = Vec::with_capacity(OBSERVED_ABSENT_SLOT_FACT_BYTE_LENGTH);
            bytes.push(record_version.tag());
            bytes.push(member_identifier.tag());
            bytes.push(operation_kind.tag());
            bytes.push(CredentialStoreSlotPresence::Absent.tag());
            bytes.extend_from_slice(target_slot_id.as_bytes());
            bytes
        }
        CredentialStoreSlotObservation::Occupied(slot) => {
            let mut bytes = Vec::with_capacity(OBSERVED_OCCUPIED_SLOT_FACT_BYTE_LENGTH);
            bytes.push(record_version.tag());
            bytes.push(member_identifier.tag());
            bytes.push(operation_kind.tag());
            bytes.push(CredentialStoreSlotPresence::Occupied.tag());
            bytes.extend_from_slice(target_slot_id.as_bytes());
            bytes.push(slot.wrapping_key_width.tag());
            bytes.push(slot.lifecycle_state.tag());
            match slot.recorded_fencing_token {
                Some(token) => {
                    bytes.push(2_u8);
                    bytes.extend_from_slice(&token.sequence().to_le_bytes());
                }
                None => {
                    bytes.push(1_u8);
                    bytes.extend_from_slice(&0_u64.to_le_bytes());
                }
            }
            bytes
        }
    }
}
