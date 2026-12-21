//! Durable `idempotency-store-port` lapsed-lease discovery, key-only reclamation/replay, and fenced outcome settlement helpers for [`super::reconcile_lifecycle`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
    SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, LapsedRecordEntry,
    LapsedRecordFilter, LapsedStageLeaseSummary, ListLapsedRecordsRequest, ResumeStageByKeyRequest,
    ResumedInFlightStage, SettleStageOutcomeRequest, SettledStageReplay,
    StageOutcomeSettledResponse, StageResumeDecision,
};

use crate::acceptance::LifecycleAcceptedForms;
use crate::declaration::{
    LifecycleFamilyOutput, LifecycleOutcomeDecodeFromSlotParams, LifecycleOutcomeFormDescriptor,
    LifecycleOutcomeProduct, LifecycleOutcomeToSettledSlotParams,
};

use super::interface::{
    LifecycleReconcileError, LifecycleReconcileValidationError, ReconciledConflictSettlement,
    ReconciledSettledReplay,
};

fn validation_err(err: LifecycleReconcileValidationError) -> LifecycleReconcileError {
    LifecycleReconcileError::Validation(Box::new(err))
}

pub(super) const fn output_operation_kind(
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

pub(super) fn expected_custodied_slot_forms(
    accepted_forms: &LifecycleAcceptedForms,
) -> Vec<SingleUseCustodySlotForm> {
    match accepted_forms.accepted_single_use_form {
        None => Vec::new(),
        Some(single_use_form) => vec![SingleUseCustodySlotForm::RawWrapper(single_use_form)],
    }
}

pub(super) struct StoreCallContext<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_params: &'a IdempotencyStoreCallParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
}

pub(super) struct LapsedLookupResult {
    pub(super) summary: Option<LapsedStageLeaseSummary>,
    pub(super) observed_at_unix_millis: u64,
}

pub(super) async fn find_lapsed_stage_lease(
    ctx: &StoreCallContext<'_>,
    stage_key_wide: StageIdempotencyKey,
    scan_batch_limit: u16,
    lapsed_filter: Option<LapsedRecordFilter>,
) -> Result<LapsedLookupResult, LifecycleReconcileError> {
    let mut latest_observed = ctx.call_started_at_unix_millis;
    if let Some(prev_ts) = stage_key_wide
        .issued_at_unix_millis()
        .checked_sub(1_u64)
        .filter(|&ts| ts >= MIN_ISSUED_AT_UNIX_MILLIS)
    {
        let predecessor = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: stage_key_wide.scope_kind(),
            correlation_id: *stage_key_wide.correlation_id(),
            stage_identity_digest: *stage_key_wide.stage_identity_digest(),
            issued_at_unix_millis: prev_ts,
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::IdempotencyPrimitive(err))
        })?;
        let listed = list_lapsed_page(ctx, 1_u16, Some(predecessor), lapsed_filter).await?;
        latest_observed = latest_observed.max(listed.observed_at_unix_millis);
        for entry in listed.entries {
            if let LapsedRecordEntry::StageLease(summary) = entry
                && summary.stage_key == stage_key_wide
            {
                return Ok(LapsedLookupResult {
                    summary: Some(*summary),
                    observed_at_unix_millis: latest_observed,
                });
            }
        }
        return Ok(LapsedLookupResult {
            summary: None,
            observed_at_unix_millis: latest_observed,
        });
    }

    let mut cursor: Option<StageIdempotencyKey> = None;
    loop {
        let listed = list_lapsed_page(ctx, scan_batch_limit, cursor, lapsed_filter).await?;
        latest_observed = latest_observed.max(listed.observed_at_unix_millis);
        for entry in listed.entries {
            if let LapsedRecordEntry::StageLease(summary) = entry {
                if summary.stage_key == stage_key_wide {
                    return Ok(LapsedLookupResult {
                        summary: Some(*summary),
                        observed_at_unix_millis: latest_observed,
                    });
                }
                if summary.stage_key > stage_key_wide {
                    return Ok(LapsedLookupResult {
                        summary: None,
                        observed_at_unix_millis: latest_observed,
                    });
                }
            }
        }
        match listed.next_cursor {
            Some(next_key)
                if next_key < stage_key_wide && cursor.is_none_or(|prev| next_key > prev) =>
            {
                cursor = Some(next_key);
            }
            Some(_) | None => {
                return Ok(LapsedLookupResult {
                    summary: None,
                    observed_at_unix_millis: latest_observed,
                });
            }
        }
    }
}

async fn list_lapsed_page(
    ctx: &StoreCallContext<'_>,
    batch_limit: u16,
    resume_after_key: Option<StageIdempotencyKey>,
    filter: Option<LapsedRecordFilter>,
) -> Result<idempotency_store_port::port::LapsedRecordsListedResponse, LifecycleReconcileError> {
    let operation_slots = IdempotencyStoreOperationSlotForms::ListLapsedRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: batch_limit,
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        ctx.store_deps,
        ctx.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.run_key,
                call_started_at_unix_millis: ctx.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ListLapsedRecords(Box::new(
                    ListLapsedRecordsRequest {
                        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                        batch_limit,
                        resume_after_key,
                        filter,
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| LifecycleReconcileError::IdempotencyStore(Box::new(err)))?;
    match output {
        IdempotencyStoreOutput::LapsedRecordsListed(listed) => Ok(*listed),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(validation_err(
            LifecycleReconcileValidationError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
                actual_operation: output_operation_kind(&other),
            },
        )),
    }
}

pub(super) async fn resume_stage_by_key(
    ctx: &StoreCallContext<'_>,
    stage_key_wide: StageIdempotencyKey,
    accepted_forms: &LifecycleAcceptedForms,
    expected_fingerprint: Option<InputFingerprint>,
) -> Result<StageResumeDecision, LifecycleReconcileError> {
    let expected_output = expected_output_slot_and_form();
    let custodied_input_slots = expected_custodied_slot_forms(accepted_forms);
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key_wide.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: expected_output.outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        ctx.store_deps,
        ctx.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.run_key,
                call_started_at_unix_millis: ctx.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: stage_key_wide,
                    expected_fingerprint,
                    expected_outcome_form: Some(expected_output.outcome_form),
                })),
            },
        },
    )
    .await
    .map_err(|err| LifecycleReconcileError::IdempotencyStore(Box::new(err)))?;
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(res) => Ok(res.decision),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(validation_err(
            LifecycleReconcileValidationError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: output_operation_kind(&other),
            },
        )),
    }
}

pub(super) fn decode_settled_replay(
    stage_key: ExecutionStageIdempotencyKey,
    computed_outcome_form: LifecycleOutcomeFormDescriptor,
    settled_replay: &SettledStageReplay,
) -> Result<ReconciledSettledReplay, LifecycleReconcileError> {
    let slot = match settled_replay.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { slots } => match slots.as_slice() {
            [first] if first.slot_index() == 0_u16 => first,
            _ => {
                return Err(validation_err(
                    LifecycleReconcileValidationError::UnexpectedStoreOutput {
                        expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                        actual_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    },
                ));
            }
        },
        SettlementOutcomePayload::ObservedSettlement(_) => {
            return Err(validation_err(
                LifecycleReconcileValidationError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    actual_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                },
            ));
        }
    };
    let outcome =
        LifecycleOutcomeProduct::decode_from_outcome_slot(LifecycleOutcomeDecodeFromSlotParams {
            slot,
            accepted_form: computed_outcome_form,
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::SettledOutcomeDecode(err))
        })?;
    Ok(ReconciledSettledReplay {
        stage_key,
        settled_fencing_token: settled_replay.outcome_record.fencing_token(),
        settled_at_unix_millis: settled_replay.outcome_record.settled_at_unix_millis(),
        retention_expires_at_unix_millis: settled_replay.retention_expires_at_unix_millis,
        output: LifecycleFamilyOutput { outcome },
    })
}

pub(super) async fn settle_output_products(
    ctx: &StoreCallContext<'_>,
    resumed_stage: ResumedInFlightStage,
    outcome: &LifecycleOutcomeProduct,
    settled_at_unix_millis: u64,
) -> Result<StageOutcomeSettledResponse, LifecycleReconcileError> {
    let ResumedInFlightStage {
        stage_key: stage_key_wide,
        active_fencing_token,
        recorded_fingerprint,
        recorded_deduplication,
        in_flight_custody_slots,
        ..
    } = resumed_stage;
    drop(in_flight_custody_slots);

    let settled_slot = outcome
        .to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0_u16 })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::SettledOutcomeDecode(err))
        })?;
    let expected_output = expected_output_slot_and_form();
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: active_fencing_token,
        settled_at_unix_millis: settled_at_unix_millis.max(stage_key_wide.issued_at_unix_millis()),
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|err| validation_err(LifecycleReconcileValidationError::IdempotencyPrimitive(err)))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.store_params.plan_params.namespace().clone(),
            stage_key: stage_key_wide,
            input_fingerprint: recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: recorded_deduplication,
            envelope,
            output_slot_declarations: vec![expected_output.slot_declaration],
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::OutcomeRecordAssembly(
                err,
            ))
        })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key_wide.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected_output.outcome_form,
        observed_fact_kind: None,
    };
    dispatch_settle(ctx, active_fencing_token, outcome_record, operation_slots).await
}

pub(super) async fn settle_observed_conflict(
    ctx: &StoreCallContext<'_>,
    stage_key: ExecutionStageIdempotencyKey,
    resumed_stage: ResumedInFlightStage,
    fact_kind: ObservedSettlementFactKind,
    observed_at_unix_millis: u64,
    observed_fact_bytes: Vec<u8>,
    settled_at_unix_millis: u64,
) -> Result<ReconciledConflictSettlement, LifecycleReconcileError> {
    let ResumedInFlightStage {
        stage_key: stage_key_wide,
        active_fencing_token,
        previous_lapsed_token,
        recorded_fingerprint,
        recorded_deduplication,
        in_flight_custody_slots,
        ..
    } = resumed_stage;
    drop(in_flight_custody_slots);

    let observed_settlement =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind,
            observed_at_unix_millis,
            observed_fact_bytes,
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::IdempotencyPrimitive(err))
        })?;
    let causal_settled_at = settled_at_unix_millis
        .max(stage_key_wide.issued_at_unix_millis())
        .max(observed_at_unix_millis);
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: active_fencing_token,
        settled_at_unix_millis: causal_settled_at,
        payload: SettlementOutcomePayload::ObservedSettlement(observed_settlement),
    })
    .map_err(|err| validation_err(LifecycleReconcileValidationError::IdempotencyPrimitive(err)))?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.store_params.plan_params.namespace().clone(),
            stage_key: stage_key_wide,
            input_fingerprint: recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|err| {
            validation_err(LifecycleReconcileValidationError::OutcomeRecordAssembly(
                err,
            ))
        })?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key_wide.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let settled = dispatch_settle(
        ctx,
        active_fencing_token,
        outcome_record.clone(),
        operation_slots,
    )
    .await?;
    let observed_outcome = match ObservedSettlementOutcomeRecord::classify(outcome_record) {
        ClassifiedOutcomeRecord::ObservedSettlement(narrowed) => *narrowed,
        ClassifiedOutcomeRecord::OutputProducts(_) => {
            return Err(validation_err(
                LifecycleReconcileValidationError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                    actual_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                },
            ));
        }
    };
    Ok(ReconciledConflictSettlement {
        stage_key,
        previous_lapsed_token,
        settled_fencing_token: settled.settled_fencing_token,
        observed_outcome,
        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
        released_unconsumed_inputs: settled.released_unconsumed_inputs,
    })
}

async fn dispatch_settle(
    ctx: &StoreCallContext<'_>,
    fencing_token: FencingToken,
    outcome_record: IdempotencyOutcomeRecord,
    operation_slots: IdempotencyStoreOperationSlotForms,
) -> Result<StageOutcomeSettledResponse, LifecycleReconcileError> {
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        ctx.store_deps,
        ctx.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.run_key,
                call_started_at_unix_millis: ctx.call_started_at_unix_millis,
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
    .map_err(|err| LifecycleReconcileError::IdempotencyStore(Box::new(err)))?;
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(*settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(validation_err(
            LifecycleReconcileValidationError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: output_operation_kind(&other),
            },
        )),
    }
}
