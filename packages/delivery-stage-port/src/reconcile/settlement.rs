//! Durable `idempotency-store-port/call` invocation helpers for `ResumeStageByKey`, `RenewStageLease`, and `SettleStageOutcome` in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeFormParams, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    PostCustodyEmittedOutputRefusalParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, SettleStageOutcomeRequest, StageLeaseRenewedResponse,
    StageOutcomeSettledResponse, StageResumedOrReplayResponse,
};

use super::interface::{DeliveryStageReconcileError, DeliveryStageReconcilePortDefect};
use super::telemetry::emit_lease_renewed_event;

fn unexpected_store_output_error(
    operation_kind: IdempotencyStoreOperationKind,
    store_call_params: &IdempotencyStoreCallParams,
) -> DeliveryStageReconcileError {
    DeliveryStageReconcileError::IdempotencyStore {
        operation_kind,
        source: Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                PostCustodyEmittedOutputRefusalParams {
                    disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    operation_kind,
                    member_identifier: Some(store_call_params.identifier),
                    declaration_error: None,
                },
            ),
        ),
    }
}

pub(super) struct ResumeStoreCallParams<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_call_params: &'a IdempotencyStoreCallParams,
    pub(super) execution_context: IdempotencyCallExecutionContext,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) expected_fingerprint: Option<InputFingerprint>,
    pub(super) custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn call_resume_stage_by_key(
    params: ResumeStoreCallParams<'_>,
) -> Result<Result<StageResumedOrReplayResponse, IdempotencyStoreError>, DeliveryStageReconcileError>
{
    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: params.stage_key.scope_kind(),
        custodied_input_slots: params.custodied_input_slots,
        expected_outcome_form: params.expected_outcome_form.clone(),
    };
    let input_form = resume_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: params.execution_context,
        operation_slots: resume_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: params.stage_key,
                expected_fingerprint: params.expected_fingerprint,
                expected_outcome_form: Some(params.expected_outcome_form),
            })),
        },
    };
    match call_idempotency_store(
        params.store_deps,
        params.store_call_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp)) => Ok(Ok(*resp)),
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(unexpected_store_output_error(
            IdempotencyStoreOperationKind::ResumeStageByKey,
            params.store_call_params,
        )),
        Err(store_error) => Ok(Err(store_error)),
    }
}

pub(super) struct RenewLeaseCallParams<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_call_params: &'a IdempotencyStoreCallParams,
    pub(super) execution_context: IdempotencyCallExecutionContext,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
}

pub(super) async fn call_renew_stage_lease(
    params: RenewLeaseCallParams<'_>,
) -> Result<StageLeaseRenewedResponse, DeliveryStageReconcileError> {
    let renew_slots = IdempotencyStoreOperationSlotForms::RenewStageLease {
        scope_kind: params.stage_key.scope_kind(),
    };
    let input_form = renew_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: params.execution_context,
        operation_slots: renew_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
                stage_key: params.stage_key,
                fencing_token: params.active_fencing_token,
            }),
        },
    };
    let response = match call_idempotency_store(
        params.store_deps,
        params.store_call_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageLeaseRenewed(resp)) => *resp,
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => {
            return Err(unexpected_store_output_error(
                IdempotencyStoreOperationKind::RenewStageLease,
                params.store_call_params,
            ));
        }
        Err(store_error) => {
            return Err(DeliveryStageReconcileError::IdempotencyStore {
                operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
                source: Box::new(store_error),
            });
        }
    };
    emit_lease_renewed_event(
        params
            .store_call_params
            .plan_params
            .timing_policy()
            .lease_duration_millis(),
        params.active_fencing_token,
        response.lease_expires_at_unix_millis,
    );
    Ok(response)
}

pub(super) struct SettleOutputProductsCallParams<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_call_params: &'a IdempotencyStoreCallParams,
    pub(super) execution_context: IdempotencyCallExecutionContext,
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) active_fencing_token: FencingToken,
    pub(super) outcome_record: IdempotencyOutcomeRecord,
    pub(super) single_use_output_custody: Vec<SingleUseCustodySlot>,
}

pub(super) async fn call_settle_output_products(
    params: SettleOutputProductsCallParams<'_>,
) -> Result<StageOutcomeSettledResponse, DeliveryStageReconcileError> {
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.outcome_record.stage_key().scope_kind(),
        record_version: params.record_version,
        outcome_form: params.expected_outcome_form,
        observed_fact_kind: None,
    };
    let input_form = settle_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: params.execution_context,
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: params.active_fencing_token,
                outcome_record: params.outcome_record,
                single_use_output_custody: params.single_use_output_custody,
            })),
        },
    };
    match call_idempotency_store(
        params.store_deps,
        params.store_call_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(resp)) => Ok(*resp),
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(unexpected_store_output_error(
            IdempotencyStoreOperationKind::SettleStageOutcome,
            params.store_call_params,
        )),
        Err(store_error) => Err(DeliveryStageReconcileError::IdempotencyStore {
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            source: Box::new(store_error),
        }),
    }
}

pub(super) struct SettleObservedCallParams<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_call_params: &'a IdempotencyStoreCallParams,
    pub(super) execution_context: IdempotencyCallExecutionContext,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) active_fencing_token: FencingToken,
    pub(super) observation: ObservedServiceSettlement,
}

pub(super) async fn call_settle_observed_settlement(
    params: SettleObservedCallParams<'_>,
) -> Result<StageOutcomeSettledResponse, DeliveryStageReconcileError> {
    let active_fencing_token = params.active_fencing_token;
    let fact_kind = params.observation.fact_kind();
    let settled_at_unix_millis = params.observation.observed_at_unix_millis();
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: params.record_version,
        fencing_token: active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(params.observation),
    })
    .map_err(|_| DeliveryStageReconcileError::NonConformantPortOutput {
        defect: DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
        active_fencing_token,
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params.store_call_params.plan_params.namespace().clone(),
            stage_key: params.stage_key,
            input_fingerprint: params.input_fingerprint,
            deduplication_identity: params.deduplication_identity,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|_| DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
            active_fencing_token,
        })?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: params.record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: params.stage_key.scope_kind(),
        record_version: params.record_version,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let input_form = settle_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: params.execution_context,
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    match call_idempotency_store(
        params.store_deps,
        params.store_call_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(resp)) => Ok(*resp),
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        ) => Err(unexpected_store_output_error(
            IdempotencyStoreOperationKind::SettleStageOutcome,
            params.store_call_params,
        )),
        Err(store_error) => Err(DeliveryStageReconcileError::IdempotencyStore {
            operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            source: Box::new(store_error),
        }),
    }
}

pub(super) fn synthesize_no_effect_observation(
    observed_at_unix_millis: u64,
    active_fencing_token: FencingToken,
) -> Result<ObservedServiceSettlement, DeliveryStageReconcileError> {
    ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        observed_at_unix_millis,
        observed_fact_bytes: Vec::new(),
    })
    .map_err(|_| DeliveryStageReconcileError::NonConformantPortOutput {
        defect: DeliveryStageReconcilePortDefect::SettlementTimestampPrecedesKeyIssue,
        active_fencing_token,
    })
}
