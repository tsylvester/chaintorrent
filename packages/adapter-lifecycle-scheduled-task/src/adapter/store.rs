//! Durable `idempotency-store-port` dispatch, replay decoding, and store-error mapping helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    InputFingerprintRecord, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration, ServiceDeduplicationForm,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreRefusalDetail, IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
    SettledStageReplay, StageLeaseAcquisitionDecision, StageOutcomeSettledResponse,
    StageResumeDecision,
};
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleOperationKind, LifecycleOutcomeDecodeFromSlotParams,
    LifecycleOutcomeFormDescriptor, LifecycleOutcomeProduct, LifecycleOutcomeToSettledSlotParams,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleDisposition, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use tracing::Instrument;

use crate::error::{
    ScheduledTaskErrorSpec, ScheduledTaskErrorVerifiedParams, ScheduledTaskLifecycleError,
    ScheduledTaskSupervisorFailureKind,
};

use super::interface::ScheduledTaskLifecycleAdapter;
use super::store_codec::reconstruct_authorization_from_recovered_inputs;
use super::telemetry::{emit_lease_lapsed, open_idempotency_store_child_span};

pub(super) struct ExpectedOutputSlotAndForm {
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) fn expected_output_slot_and_form() -> ExpectedOutputSlotAndForm {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_declaration,
        });
    ExpectedOutputSlotAndForm {
        slot_declaration,
        outcome_form,
    }
}

fn pre_custody_refusal(
    detail: LifecycleVerifiedPreCustodyRefusalDetail,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleError {
    LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail,
            unconsumed_authorization,
        },
    })
}

fn post_custody_supervisor_err(
    operation: LifecycleOperationKind,
    disposition: LifecyclePostCustodyDisposition,
    failure_kind: ScheduledTaskSupervisorFailureKind,
) -> Box<LifecycleError> {
    Box::new(
        ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams {
            operation,
            spec: ScheduledTaskErrorSpec::PostCustodySupervisor {
                disposition,
                failure_kind,
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) fn map_store_error(
    operation: LifecycleOperationKind,
    store_error: IdempotencyStoreError,
    mut fresh_unconsumed_auth: Option<SingleUseLifecycleAuthorizationProduct>,
    auth_slot: LifecycleAuthorizationSlotForm,
) -> LifecycleError {
    let split = store_error.split_unconsumed_single_use_inputs();
    let err = split.error_without_inputs;
    if fresh_unconsumed_auth.is_none() {
        fresh_unconsumed_auth =
            reconstruct_authorization_from_recovered_inputs(auth_slot, &split.recovered_inputs);
    }
    if let Some(detail) = err.refusal_detail() {
        match detail {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return pre_custody_refusal(
                    LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
                    fresh_unconsumed_auth.take(),
                );
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return pre_custody_refusal(
                    LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
                    fresh_unconsumed_auth.take(),
                );
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record) => {
                let envelope = observed_record.record().envelope().clone();
                if let SettlementOutcomeNarrowing::ObservedSettlement(outcome) =
                    envelope.into_narrowing()
                {
                    return LifecycleError::new(LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::ReplayedFailure {
                            disposition: LifecycleDisposition::ValueRefusal,
                            outcome,
                        },
                    });
                }
            }
            IdempotencyStoreRefusalDetail::LeaseLapsed(_) => emit_lease_lapsed(operation),
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {}
        }
    }
    let spec = match err.disposition() {
        IdempotencyStoreDisposition::ValueRefusal => {
            ScheduledTaskErrorSpec::PreCustodyIdempotencyStore {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                error: Box::new(err),
                unconsumed_authorization: fresh_unconsumed_auth,
            }
        }
        IdempotencyStoreDisposition::PreEffectFailure => {
            ScheduledTaskErrorSpec::PreCustodyIdempotencyStore {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                error: Box::new(err),
                unconsumed_authorization: fresh_unconsumed_auth,
            }
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            ScheduledTaskErrorSpec::PostCustodyIdempotencyStore {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                error: Box::new(err),
            }
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            ScheduledTaskErrorSpec::PostCustodyIdempotencyStore {
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                error: Box::new(err),
            }
        }
    };
    ScheduledTaskLifecycleError::new(ScheduledTaskErrorVerifiedParams { operation, spec })
        .into_lifecycle_error()
}

pub(super) fn decode_replayed_outcome(
    operation: LifecycleOperationKind,
    settled_replay: &SettledStageReplay,
    computed_outcome_form: LifecycleOutcomeFormDescriptor,
) -> Result<LifecycleOutcomeProduct, Box<LifecycleError>> {
    let divergence = || {
        post_custody_supervisor_err(
            operation,
            LifecyclePostCustodyDisposition::SettledPostEffect,
            ScheduledTaskSupervisorFailureKind::PostEffectStateDivergence,
        )
    };
    let slot = match settled_replay.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => match slots.as_slice() {
            [first] if first.slot_index() == 0_u16 => first,
            _ => return Err(divergence()),
        },
        SettlementOutcomePayload::ObservedSettlement(_) => return Err(divergence()),
    };
    LifecycleOutcomeProduct::decode_from_outcome_slot(LifecycleOutcomeDecodeFromSlotParams {
        slot,
        accepted_form: computed_outcome_form,
    })
    .map_err(|_| divergence())
}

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

async fn dispatch_store_call(
    adapter: &ScheduledTaskLifecycleAdapter,
    op_kind: IdempotencyStoreOperationKind,
    run_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    operation_slots: IdempotencyStoreOperationSlotForms,
    input: IdempotencyStoreInput,
) -> Result<IdempotencyStoreOutput, IdempotencyStoreError> {
    let input_form = operation_slots.to_input_form();
    let span = open_idempotency_store_child_span(adapter.store_call_params.identifier, op_kind);
    call_idempotency_store(
        &adapter.idempotency_store,
        adapter.store_call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload { input_form, input },
        },
    )
    .instrument(span)
    .await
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
    adapter: &ScheduledTaskLifecycleAdapter,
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
    let output = dispatch_store_call(
        adapter,
        IdempotencyStoreOperationKind::AcquireStageLease,
        inputs.stage_key,
        inputs.call_started_at_unix_millis,
        operation_slots,
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: inputs.stage_key,
            input_fingerprint: inputs.input_fingerprint,
            single_use_custody_inputs: inputs.custody_slots,
            deduplication_identity: Some(inputs.deduplication_identity),
            expected_outcome_form: expected.outcome_form,
        })),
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
            adapter.store_call_params.identifier,
            IdempotencyStoreOperationKind::AcquireStageLease,
        )),
    }
}

pub(super) async fn call_store_resume_by_key(
    adapter: &ScheduledTaskLifecycleAdapter,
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
    let output = dispatch_store_call(
        adapter,
        IdempotencyStoreOperationKind::ResumeStageByKey,
        stage_key_wide,
        call_started_at_unix_millis,
        operation_slots,
        IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
            stage_key: stage_key_wide,
            expected_fingerprint: None,
            expected_outcome_form: Some(expected.outcome_form),
        })),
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
            adapter.store_call_params.identifier,
            IdempotencyStoreOperationKind::ResumeStageByKey,
        )),
    }
}

pub(super) struct SettleStageParams {
    pub(super) operation: LifecycleOperationKind,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) call_started_at_unix_millis: u64,
}

pub(super) async fn call_store_settle_output(
    adapter: &ScheduledTaskLifecycleAdapter,
    settle: SettleStageParams,
    outcome: &LifecycleOutcomeProduct,
) -> Result<StageOutcomeSettledResponse, Box<LifecycleError>> {
    let fault = || {
        post_custody_supervisor_err(
            settle.operation,
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
            ScheduledTaskSupervisorFailureKind::SupervisorProtocolFault,
        )
    };
    let settled_slot = outcome
        .to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0_u16 })
        .map_err(|_| fault())?;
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
    .map_err(|_| fault())?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter.store_call_params.plan_params.namespace().clone(),
            stage_key: settle.stage_key,
            input_fingerprint: settle.input_fingerprint,
            deduplication_identity: settle.deduplication_identity.clone(),
            envelope,
            output_slot_declarations: vec![expected.slot_declaration],
        })
        .map_err(|_| fault())?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: settle.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected.outcome_form,
        observed_fact_kind: None,
    };
    dispatch_settle_outcome(adapter, &settle, outcome_record, operation_slots)
        .await
        .map_err(|store_err| {
            Box::new(map_store_error(
                settle.operation,
                store_err,
                None,
                LifecycleAuthorizationSlotForm::Absent,
            ))
        })
}

pub(super) struct ObservedConflictSettlementInput {
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) observed_fact_bytes: Vec<u8>,
}

pub(super) async fn call_store_settle_observed_conflict(
    adapter: &ScheduledTaskLifecycleAdapter,
    settle: &SettleStageParams,
    conflict: ObservedConflictSettlementInput,
) -> Result<StageOutcomeSettledResponse, IdempotencyStoreError> {
    let settle_err = || {
        unexpected_store_output_err(
            adapter.store_call_params.identifier,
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
            namespace: adapter.store_call_params.plan_params.namespace().clone(),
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
    dispatch_settle_outcome(adapter, settle, outcome_record, operation_slots).await
}

async fn dispatch_settle_outcome(
    adapter: &ScheduledTaskLifecycleAdapter,
    settle: &SettleStageParams,
    outcome_record: IdempotencyOutcomeRecord,
    operation_slots: IdempotencyStoreOperationSlotForms,
) -> Result<StageOutcomeSettledResponse, IdempotencyStoreError> {
    let output = dispatch_store_call(
        adapter,
        IdempotencyStoreOperationKind::SettleStageOutcome,
        settle.stage_key,
        settle.call_started_at_unix_millis,
        operation_slots,
        IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: settle.active_fencing_token,
            outcome_record,
            single_use_output_custody: Vec::new(),
        })),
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
            adapter.store_call_params.identifier,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        )),
    }
}
