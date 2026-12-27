//! Asynchronous `idempotency-store-port/call` dispatch helpers (lease acquisition, resumption, and settlement) for [`super`].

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
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleOperationKind, LifecycleOutcomeProduct, LifecycleOutcomeToSettledSlotParams,
};
use tracing::Instrument;

use crate::error::LaunchdSupervisorPhase;

use super::interface::{LAUNCHD_ADAPTER_TRACING_TARGET, LaunchdLifecycleAdapter};
use super::store_ops::expected_output_slot_and_form;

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
    pub(super) lifecycle_op: LifecycleOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) input_fingerprint: InputFingerprintRecord,
    pub(super) fingerprint_slots: Vec<InputFingerprintSlotForm>,
    pub(super) custody_slots: Vec<SingleUseCustodySlot>,
    pub(super) custody_slot_forms: Vec<SingleUseCustodySlotForm>,
    pub(super) deduplication_identity: ServiceDeduplicationIdentity,
}

pub(super) async fn call_store_acquire_lease(
    adapter: &LaunchdLifecycleAdapter,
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
    let span = tracing::info_span!(
        target: LAUNCHD_ADAPTER_TRACING_TARGET,
        "call_idempotency_store",
        member = "launchd",
        operation = inputs.lifecycle_op.name(),
        store_operation = IdempotencyStoreOperationKind::AcquireStageLease.name(),
        phase = LaunchdSupervisorPhase::CustodyLease.name(),
    );
    let output = call_idempotency_store(
        &adapter.idempotency_store.deps,
        adapter.idempotency_store.call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: adapter.run_key,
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
    .instrument(span)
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
            adapter.idempotency_store.call_params.identifier,
            IdempotencyStoreOperationKind::AcquireStageLease,
        )),
    }
}

pub(super) async fn call_store_resume_by_key(
    adapter: &LaunchdLifecycleAdapter,
    lifecycle_op: LifecycleOperationKind,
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
    let span = tracing::info_span!(
        target: LAUNCHD_ADAPTER_TRACING_TARGET,
        "call_idempotency_store",
        member = "launchd",
        operation = lifecycle_op.name(),
        store_operation = IdempotencyStoreOperationKind::ResumeStageByKey.name(),
        phase = LaunchdSupervisorPhase::CustodyLease.name(),
    );
    let output = call_idempotency_store(
        &adapter.idempotency_store.deps,
        adapter.idempotency_store.call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: adapter.run_key,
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
    .instrument(span)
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
            adapter.idempotency_store.call_params.identifier,
            IdempotencyStoreOperationKind::ResumeStageByKey,
        )),
    }
}

pub(super) struct SettleStageParams {
    pub(super) lifecycle_op: LifecycleOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) call_started_at_unix_millis: u64,
}

async fn dispatch_settle_stage(
    adapter: &LaunchdLifecycleAdapter,
    settle: SettleStageParams,
    settled_at_unix_millis: u64,
    outcome_record: IdempotencyOutcomeRecord,
    operation_slots: IdempotencyStoreOperationSlotForms,
) -> Result<StageOutcomeSettledResponse, IdempotencyStoreError> {
    let input_form = operation_slots.to_input_form();
    let span = tracing::info_span!(
        target: LAUNCHD_ADAPTER_TRACING_TARGET,
        "call_idempotency_store",
        member = "launchd",
        operation = settle.lifecycle_op.name(),
        store_operation = IdempotencyStoreOperationKind::SettleStageOutcome.name(),
        phase = LaunchdSupervisorPhase::CustodyLease.name(),
    );
    let output = call_idempotency_store(
        &adapter.idempotency_store.deps,
        adapter.idempotency_store.call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: adapter.run_key,
                call_started_at_unix_millis: settled_at_unix_millis,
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
    .instrument(span)
    .await?;

    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(res) => Ok(*res),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(unexpected_store_output_err(
            adapter.idempotency_store.call_params.identifier,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        )),
    }
}

pub(super) async fn call_store_settle_output(
    adapter: &LaunchdLifecycleAdapter,
    settle: SettleStageParams,
    outcome: &LifecycleOutcomeProduct,
) -> Result<StageOutcomeSettledResponse, IdempotencyStoreError> {
    let mk_err = || {
        unexpected_store_output_err(
            adapter.idempotency_store.call_params.identifier,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        )
    };
    let settled_slot = outcome
        .to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0_u16 })
        .map_err(|_| mk_err())?;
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
    .map_err(|_| mk_err())?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter
                .idempotency_store
                .call_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: settle.stage_key,
            input_fingerprint: settle.input_fingerprint,
            deduplication_identity: settle.deduplication_identity.clone(),
            envelope,
            output_slot_declarations: vec![expected.slot_declaration],
        })
        .map_err(|_| mk_err())?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: settle.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected.outcome_form,
        observed_fact_kind: None,
    };
    dispatch_settle_stage(
        adapter,
        settle,
        settled_at_unix_millis,
        outcome_record,
        operation_slots,
    )
    .await
}

pub(super) async fn call_store_settle_observed_conflict(
    adapter: &LaunchdLifecycleAdapter,
    settle: SettleStageParams,
    fact_kind: ObservedSettlementFactKind,
    observed_fact_bytes: Vec<u8>,
) -> Result<StageOutcomeSettledResponse, IdempotencyStoreError> {
    let mk_err = || {
        unexpected_store_output_err(
            adapter.idempotency_store.call_params.identifier,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        )
    };
    let settled_at_unix_millis = settle
        .call_started_at_unix_millis
        .max(settle.stage_key.issued_at_unix_millis());
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind,
        observed_at_unix_millis: settled_at_unix_millis,
        observed_fact_bytes,
    })
    .map_err(|_| mk_err())?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: settle.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .map_err(|_| mk_err())?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter
                .idempotency_store
                .call_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: settle.stage_key,
            input_fingerprint: settle.input_fingerprint,
            deduplication_identity: settle.deduplication_identity.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|_| mk_err())?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: settle.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    dispatch_settle_stage(
        adapter,
        settle,
        settled_at_unix_millis,
        outcome_record,
        operation_slots,
    )
    .await
}
