//! Asynchronous `idempotency-store-port` dispatch helpers (lease acquisition, key resumption, and output/observed-conflict settlement) for [`super::LifecyclePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    InputFingerprintRecord, InputFingerprintSlotForm, ObservedSettlementOutcomeFormParams,
    ServiceDeduplicationForm, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
    StageLeaseAcquisitionDecision, StageOutcomeSettledResponse, StageResumeDecision,
};

use crate::acceptance::LifecycleAcceptedForms;
use crate::declaration::{
    LifecycleDeclarationError, LifecycleOutcomeProduct, LifecycleOutcomeToSettledSlotParams,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecycleReceiptSlot,
};

use super::interface_errors::LifecycleSubstituteMemberError;
use super::interface_substitute::LifecyclePortSubstitute;
use super::invoke_store::{expected_output_slot_and_form, map_store_error};

fn unexpected_store_output_err(
    identifier: IdempotencyStoreIdentifier,
    operation_kind: IdempotencyStoreOperationKind,
) -> IdempotencyStoreError {
    IdempotencyStoreError::from_pre_custody_receipt_refusal(PreCustodyReceiptRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
        member_identifier: Some(identifier),
        receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
            ScopedReceiptFormRefusalParams {
                target: OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                },
                declaration_error: None,
            },
        ),
        unconsumed_single_use_slots: Vec::new(),
    })
}

pub(super) struct AcquireStoreInputs {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) input_fingerprint: InputFingerprintRecord,
    pub(super) fingerprint_slots: Vec<InputFingerprintSlotForm>,
    pub(super) custody_slots: Vec<SingleUseCustodySlot>,
    pub(super) custody_slot_forms: Vec<SingleUseCustodySlotForm>,
    pub(super) deduplication_identity: ServiceDeduplicationIdentity,
}

pub(super) async fn call_store_acquire_lease(
    sub: &LifecyclePortSubstitute,
    inputs: AcquireStoreInputs,
) -> Result<StageLeaseAcquisitionDecision, IdempotencyStoreError> {
    let expected = expected_output_slot_and_form();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: inputs.stage_key.scope_kind(),
        fingerprint_slots: inputs.fingerprint_slots,
        custody_slots: inputs.custody_slot_forms,
        deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
        expected_outcome_form: expected.outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &sub.idempotency_store,
        sub.store_call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: inputs.stage_key,
                call_started_at_unix_millis: inputs.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: inputs.stage_key,
                        input_fingerprint: inputs.input_fingerprint,
                        single_use_custody_inputs: inputs.custody_slots,
                        deduplication_identity: Some(inputs.deduplication_identity),
                        expected_outcome_form: expected.outcome_form,
                    },
                )),
            },
        },
    )
    .await?;
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(res) => Ok(res.decision),
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(unexpected_store_output_err(
            sub.store_call_params.identifier,
            IdempotencyStoreOperationKind::AcquireStageLease,
        )),
    }
}

pub(super) async fn call_store_resume_by_key(
    sub: &LifecyclePortSubstitute,
    stage_key: ExecutionStageIdempotencyKey,
    call_started_at_unix_millis: u64,
    accepted_forms: &LifecycleAcceptedForms,
) -> Result<StageResumeDecision, IdempotencyStoreError> {
    let stage_key_wide = stage_key.into_stage_idempotency_key();
    let expected = expected_output_slot_and_form();
    let custodied_input_slots = match accepted_forms.accepted_single_use_form {
        None => Vec::new(),
        Some(su_form) => vec![SingleUseCustodySlotForm::RawWrapper(su_form)],
    };
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key_wide.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: expected.outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &sub.idempotency_store,
        sub.store_call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key_wide,
                call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: stage_key_wide,
                    expected_fingerprint: None,
                    expected_outcome_form: Some(expected.outcome_form),
                })),
            },
        },
    )
    .await?;
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(res) => Ok(res.decision),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(unexpected_store_output_err(
            sub.store_call_params.identifier,
            IdempotencyStoreOperationKind::ResumeStageByKey,
        )),
    }
}

pub(super) struct SettleStageParams {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) call_started_at_unix_millis: u64,
}

pub(super) async fn call_store_settle_output(
    sub: &LifecyclePortSubstitute,
    settle: SettleStageParams,
    outcome: &LifecycleOutcomeProduct,
) -> Result<StageOutcomeSettledResponse, Box<LifecycleError>> {
    let settled_slot = outcome
        .to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0_u16 })
        .map_err(|source| {
            Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PostCustodyMemberSource {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                        slot: LifecycleReceiptSlot::Outcome,
                        source,
                    }),
                },
            }))
        })?;
    let expected = expected_output_slot_and_form();
    let settled_at_unix_millis = settle
        .call_started_at_unix_millis
        .max(settle.stage_key.issued_at_unix_millis());
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: settle.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|err| {
        Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::PostCustodyMemberSource {
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                    slot: LifecycleReceiptSlot::Outcome,
                    source: LifecycleDeclarationError::IdempotencyPrimitive(err),
                }),
            },
        }))
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: sub.store_call_params.plan_params.namespace().clone(),
            stage_key: settle.stage_key,
            input_fingerprint: settle.input_fingerprint,
            deduplication_identity: settle.deduplication_identity.clone(),
            envelope,
            output_slot_declarations: vec![expected.slot_declaration],
        })
        .map_err(|_| {
            Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
                spec: LifecycleErrorSpec::PostCustodyMemberSource {
                    disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                    member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                        slot: LifecycleReceiptSlot::Outcome,
                        source: LifecycleDeclarationError::EmptyProductEncoding,
                    }),
                },
            }))
        })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: settle.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected.outcome_form,
        observed_fact_kind: None,
    };
    dispatch_settle_outcome(sub, settle, outcome_record, operation_slots)
        .await
        .map_err(|store_err| Box::new(map_store_error(store_err, None)))
}

pub(super) struct ObservedConflictSettlementInput {
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) observed_fact_bytes: Vec<u8>,
}

pub(super) async fn call_store_settle_observed_conflict(
    sub: &LifecyclePortSubstitute,
    settle: SettleStageParams,
    conflict: ObservedConflictSettlementInput,
) -> Result<StageOutcomeSettledResponse, IdempotencyStoreError> {
    let settle_err = || {
        unexpected_store_output_err(
            sub.store_call_params.identifier,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        )
    };
    let observed_settlement =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: conflict.fact_kind,
            observed_at_unix_millis: conflict.observed_at_unix_millis,
            observed_fact_bytes: conflict.observed_fact_bytes,
        })
        .map_err(|_| settle_err())?;
    let settled_at_unix_millis = settle
        .call_started_at_unix_millis
        .max(settle.stage_key.issued_at_unix_millis())
        .max(conflict.observed_at_unix_millis);
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: settle.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed_settlement),
    })
    .map_err(|_| settle_err())?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: sub.store_call_params.plan_params.namespace().clone(),
            stage_key: settle.stage_key,
            input_fingerprint: settle.input_fingerprint,
            deduplication_identity: settle.deduplication_identity.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|_| settle_err())?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(conflict.fact_kind),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: settle.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(conflict.fact_kind),
    };
    dispatch_settle_outcome(sub, settle, outcome_record, operation_slots).await
}

async fn dispatch_settle_outcome(
    sub: &LifecyclePortSubstitute,
    settle: SettleStageParams,
    outcome_record: IdempotencyOutcomeRecord,
    operation_slots: IdempotencyStoreOperationSlotForms,
) -> Result<StageOutcomeSettledResponse, IdempotencyStoreError> {
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &sub.idempotency_store,
        sub.store_call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: settle.stage_key,
                call_started_at_unix_millis: settle.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: settle.active_fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await?;
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(*settled),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(unexpected_store_output_err(
            sub.store_call_params.identifier,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        )),
    }
}
