//! Store `ResumeStageByKey` replay handling, receipt validation/canonicalization, and `SettleStageOutcome` persistence helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedSettlementFactKind, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{IdempotencyStoreCallPayload, call_idempotency_store};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, ObservedSettlementOutcomeRecord,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    ResumeStageByKeyRequest, ResumedInFlightStage, SettleStageOutcomeRequest, SettledStageReplay,
    StageOutcomeSettledResponse,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;

use crate::acceptance::SubmissionAcceptedOutputForms;
use crate::declaration::{
    ReceiptOutputSlotParams, SubmissionDeclarationError, SubmissionFinalityMode,
    SubmissionOperationKind, SubmissionOutcomeFromEnvelopeParams, SubmissionOutcomePayload,
    SubmissionOutcomeRecord, SubmissionOutcomeRecordConstructorParams, SubmissionReceipt,
    SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams, SubmissionReceiptView, SubmissionSettlementStatus,
};

use super::interface::{
    SubmissionReconcileAlreadySettledReceipt, SubmissionReconcileAlreadySettledRefusal,
    SubmissionReconcileDeps, SubmissionReconcileError, SubmissionReconcileOutcome,
    SubmissionReconcileParams, SubmissionReconcilePayload, SubmissionReconcileSettledReceipt,
    SubmissionReconcileSettledRefusal,
};
use super::telemetry::emit_retention_persisted_setting_event;
use super::validation::matches_chain_intent_dedup;

pub(super) const fn store_output_operation_kind(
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

pub(super) fn single_receipt_outcome_slot() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

pub(super) fn expected_receipt_outcome_form(
    version: SettlementOutcomeRecordVersion,
) -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: version,
        output_slot: single_receipt_outcome_slot(),
    })
}

pub(super) fn build_resume_store_payload(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
) -> IdempotencyStoreCallPayload {
    let custodied_input_slots = match params.submission_plan_params.operation_kind() {
        SubmissionOperationKind::SubmitIntent => vec![SingleUseCustodySlotForm::SignedIntent(
            params.submission_plan_params.signed_intent_form(),
        )],
        SubmissionOperationKind::QueryReceipt
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => Vec::new(),
    };
    let expected_outcome_form = expected_receipt_outcome_form(params.outcome_record_version);
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: payload.stage_key.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    IdempotencyStoreCallPayload {
        execution_context: payload.execution_context,
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: payload.stage_key.into_stage_idempotency_key(),
                expected_fingerprint: payload.expected_input_fingerprint,
                expected_outcome_form: Some(expected_outcome_form),
            })),
        },
    }
}

pub(super) fn handle_settled_receipt_replay(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
    accepted_submission_forms: &SubmissionAcceptedOutputForms,
    replay: SettledStageReplay,
) -> Result<SubmissionReconcileOutcome, SubmissionReconcileError> {
    if let Some(recorded) = replay.outcome_record.deduplication_identity()
        && !matches_chain_intent_dedup(recorded, &payload.deduplication_key)
    {
        return Err(SubmissionReconcileError::RecordedDeduplicationMismatch);
    }
    let outcome_record =
        SubmissionOutcomeRecord::from_outcome_envelope(SubmissionOutcomeFromEnvelopeParams {
            identifier: params.identifier,
            deduplication_key: payload.deduplication_key.clone(),
            receipt_form: accepted_submission_forms.receipt_form,
            envelope: replay.outcome_record.envelope().clone(),
        })
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
    let receipt = match outcome_record.payload() {
        SubmissionOutcomePayload::SettledReceipt(receipt) => receipt.clone(),
        SubmissionOutcomePayload::ObservedSettlement(_) => {
            return Err(SubmissionReconcileError::Declaration(Box::new(
                SubmissionDeclarationError::OutcomeEnvelopeSlotCountInvalid { actual_count: 0 },
            )));
        }
    };
    Ok(SubmissionReconcileOutcome::AlreadySettledReceipt(Box::new(
        SubmissionReconcileAlreadySettledReceipt {
            stage_key: payload.stage_key,
            outcome_record,
            receipt,
            retention_expires_at_unix_millis: replay.retention_expires_at_unix_millis,
            output_slot_statuses: replay.output_slot_statuses,
        },
    )))
}

pub(super) fn handle_replayed_observed_refusal(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
    observed_record: &ObservedSettlementOutcomeRecord,
) -> Result<SubmissionReconcileOutcome, SubmissionReconcileError> {
    if let Some(recorded) = observed_record.deduplication_identity()
        && !matches_chain_intent_dedup(recorded, &payload.deduplication_key)
    {
        return Err(SubmissionReconcileError::RecordedDeduplicationMismatch);
    }
    let observation = observed_record.observed_settlement().clone();
    let fencing_token = observed_record.fencing_token();
    let settled_at_unix_millis = observed_record.settled_at_unix_millis();
    let observed_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: observed_record.record_version(),
            fencing_token,
            settled_at_unix_millis,
            observation: observation.clone(),
        })
        .map_err(SubmissionReconcileError::IdempotencyPrimitive)?;
    let outcome_record =
        SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version: observed_record.record_version(),
            identifier: params.identifier,
            deduplication_key: payload.deduplication_key.clone(),
            payload: SubmissionOutcomePayload::ObservedSettlement(observed_outcome),
        })
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
    Ok(SubmissionReconcileOutcome::AlreadySettledObservedRefusal(
        Box::new(SubmissionReconcileAlreadySettledRefusal {
            stage_key: payload.stage_key,
            outcome_record,
            fencing_token,
            settled_at_unix_millis,
            observation,
        }),
    ))
}

struct ValidatedSubmissionReceipt {
    receipt: SubmissionReceipt,
    view: SubmissionReceiptView,
}

struct ReleasedCustodyIntent {
    signed_intent: Option<SignedIntentProduct>,
}

fn validate_and_canonicalize_receipt(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
    accepted_submission_forms: &SubmissionAcceptedOutputForms,
    receipt: SubmissionReceipt,
) -> Result<ValidatedSubmissionReceipt, SubmissionReconcileError> {
    let expected_form = accepted_submission_forms.receipt_form;
    let actual_form = receipt.form_descriptor();
    let (canonical_receipt, view) = if actual_form == expected_form {
        let decoded = receipt
            .decode_receipt(SubmissionReceiptReceiptParams {
                accepted_form: expected_form,
            })
            .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
        (receipt, decoded)
    } else if expected_form == SubmissionReceiptFormDescriptor::OnChainCommit
        && actual_form == SubmissionReceiptFormDescriptor::ConfirmedSettlement
        && params.submission_plan_params.finality_mode() == SubmissionFinalityMode::Terminal
    {
        let decoded = receipt
            .decode_receipt(SubmissionReceiptReceiptParams {
                accepted_form: SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            })
            .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
        let canonical_view = SubmissionReceiptView {
            identifier: decoded.identifier,
            funding_mode: decoded.funding_mode,
            finality_mode: SubmissionFinalityMode::Terminal,
            settlement_status: SubmissionSettlementStatus::ConfirmedAtTier,
            settlement_tier: decoded.settlement_tier,
            deduplication_key: decoded.deduplication_key,
            tx_or_operation_id: decoded.tx_or_operation_id,
            settled_at_unix_millis: decoded.settled_at_unix_millis,
            sponsorship_units_consumed: decoded.sponsorship_units_consumed,
        };
        let canonical_receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
            form_descriptor: SubmissionReceiptFormDescriptor::OnChainCommit,
            view: canonical_view.clone(),
        })
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
        (canonical_receipt, canonical_view)
    } else {
        return Err(SubmissionReconcileError::PortReceiptFormDisallowed {
            expected_form,
            actual_form,
        });
    };

    if view.identifier != params.identifier {
        return Err(SubmissionReconcileError::PortResponseIdentityMismatch {
            expected_identifier: params.identifier,
            actual_identifier: view.identifier,
        });
    }
    if view.funding_mode != params.submission_plan_params.funding_mode() {
        return Err(SubmissionReconcileError::PortReceiptFundingMismatch {
            expected_mode: params.submission_plan_params.funding_mode(),
            actual_mode: view.funding_mode,
        });
    }
    if view.deduplication_key != payload.deduplication_key {
        return Err(SubmissionReconcileError::PortResponseDeduplicationMismatch);
    }
    let minimum_tier = params.submission_plan_params.minimum_confirmation_tier();
    if !view.settlement_tier.satisfies_minimum(minimum_tier) {
        return Err(SubmissionReconcileError::PortReceiptTierBelowMinimum {
            minimum_tier,
            actual_tier: view.settlement_tier,
        });
    }
    let issued_at = payload.stage_key.issued_at_unix_millis();
    if view.settled_at_unix_millis < issued_at {
        return Err(SubmissionReconcileError::PortTimestampPrecedesKeyIssue {
            issued_at_unix_millis: issued_at,
            observed_at_unix_millis: view.settled_at_unix_millis,
        });
    }
    Ok(ValidatedSubmissionReceipt {
        receipt: canonical_receipt,
        view,
    })
}

fn extract_released_signed_intent(
    params: &SubmissionReconcileParams,
    expect_signed_intent: bool,
    mut released: RecoveredSingleUseInputs,
) -> Result<ReleasedCustodyIntent, SubmissionReconcileError> {
    let actual_total = released.total_slot_count();
    if expect_signed_intent {
        if actual_total != 1 || released.signed_intents.len() != 1 {
            return Err(SubmissionReconcileError::UnexpectedReleasedCustody {
                expected_signed_intent_count: 1,
                actual_total_slot_count: actual_total,
            });
        }
        let Some(slot) = released.signed_intents.pop() else {
            return Err(SubmissionReconcileError::UnexpectedReleasedCustody {
                expected_signed_intent_count: 1,
                actual_total_slot_count: actual_total,
            });
        };
        if slot.slot_index != 0
            || slot.slot_form != params.submission_plan_params.signed_intent_form()
        {
            return Err(SubmissionReconcileError::UnexpectedReleasedCustody {
                expected_signed_intent_count: 1,
                actual_total_slot_count: actual_total,
            });
        }
        Ok(ReleasedCustodyIntent {
            signed_intent: Some(slot.product),
        })
    } else if actual_total != 0 {
        Err(SubmissionReconcileError::UnexpectedReleasedCustody {
            expected_signed_intent_count: 0,
            actual_total_slot_count: actual_total,
        })
    } else {
        Ok(ReleasedCustodyIntent {
            signed_intent: None,
        })
    }
}

async fn invoke_settle_stage_outcome(
    deps: &SubmissionReconcileDeps,
    params: &SubmissionReconcileParams,
    call_payload: IdempotencyStoreCallPayload,
) -> Result<StageOutcomeSettledResponse, SubmissionReconcileError> {
    let output = call_idempotency_store(
        &deps.idempotency_store_deps,
        params.store_call_params.clone(),
        call_payload,
    )
    .await
    .map_err(|err| SubmissionReconcileError::IdempotencyStore(Box::new(err)))?;
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(*settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(SubmissionReconcileError::StoreOutputOperationMismatch {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) struct SettleReceiptContext<'a> {
    pub(super) deps: &'a SubmissionReconcileDeps,
    pub(super) params: &'a SubmissionReconcileParams,
    pub(super) payload: &'a SubmissionReconcilePayload,
    pub(super) accepted_submission_forms: &'a SubmissionAcceptedOutputForms,
    pub(super) reclaimed: &'a ResumedInFlightStage,
    pub(super) from_rerun: bool,
}

pub(super) async fn settle_receipt_outcome(
    ctx: SettleReceiptContext<'_>,
    receipt: SubmissionReceipt,
) -> Result<SubmissionReconcileOutcome, SubmissionReconcileError> {
    let ValidatedSubmissionReceipt {
        receipt: canonical_receipt,
        view,
    } = validate_and_canonicalize_receipt(
        ctx.params,
        ctx.payload,
        ctx.accepted_submission_forms,
        receipt,
    )?;
    let settled_slot = canonical_receipt
        .to_settled_output_slot(ReceiptOutputSlotParams { slot_index: 0 })
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
    let envelope_settled_at = view
        .settled_at_unix_millis
        .max(ctx.reclaimed.granted_at_unix_millis);
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: ctx.params.outcome_record_version,
        fencing_token: ctx.reclaimed.active_fencing_token,
        settled_at_unix_millis: envelope_settled_at,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(SubmissionReconcileError::IdempotencyPrimitive)?;
    let store_outcome =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_call_params.plan_params.namespace().clone(),
            stage_key: ctx.payload.stage_key.into_stage_idempotency_key(),
            input_fingerprint: ctx.reclaimed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: ctx.reclaimed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: vec![single_receipt_outcome_slot()],
        })
        .map_err(|err| SubmissionReconcileError::IdempotencyStoreDeclaration(Box::new(err)))?;
    let outcome_record =
        SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version: ctx.params.outcome_record_version,
            identifier: ctx.params.identifier,
            deduplication_key: ctx.payload.deduplication_key.clone(),
            payload: SubmissionOutcomePayload::SettledReceipt(canonical_receipt.clone()),
        })
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.payload.stage_key.scope_kind(),
        record_version: ctx.params.outcome_record_version,
        outcome_form: expected_receipt_outcome_form(ctx.params.outcome_record_version),
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: ctx.payload.execution_context,
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: ctx.reclaimed.active_fencing_token,
                outcome_record: store_outcome,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let settled = invoke_settle_stage_outcome(ctx.deps, ctx.params, call_payload).await?;
    let _ = extract_released_signed_intent(ctx.params, false, settled.released_unconsumed_inputs)?;
    emit_retention_persisted_setting_event(
        ctx.params
            .store_call_params
            .plan_params
            .timing_policy()
            .retention_duration_millis(),
        settled.retention_expires_at_unix_millis,
    );
    let record = Box::new(SubmissionReconcileSettledReceipt {
        stage_key: ctx.payload.stage_key,
        active_fencing_token: ctx.reclaimed.active_fencing_token,
        previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
        outcome_record,
        receipt: canonical_receipt,
        settled_at_unix_millis: settled.settled_at_unix_millis,
        retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
    });
    if ctx.from_rerun {
        Ok(SubmissionReconcileOutcome::SettledAfterRerun(record))
    } else {
        Ok(SubmissionReconcileOutcome::SettledFromQueryReceipt(record))
    }
}

pub(super) struct SettleObservedContext<'a> {
    pub(super) deps: &'a SubmissionReconcileDeps,
    pub(super) params: &'a SubmissionReconcileParams,
    pub(super) payload: &'a SubmissionReconcilePayload,
    pub(super) reclaimed: &'a ResumedInFlightStage,
}

pub(super) async fn settle_observed_refusal_outcome(
    ctx: SettleObservedContext<'_>,
    observation: ObservedServiceSettlement,
) -> Result<SubmissionReconcileOutcome, SubmissionReconcileError> {
    let settled_at_for_envelope = observation
        .observed_at_unix_millis()
        .max(ctx.reclaimed.granted_at_unix_millis);
    let fact_kind = observation.fact_kind();
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: ctx.params.outcome_record_version,
        fencing_token: ctx.reclaimed.active_fencing_token,
        settled_at_unix_millis: settled_at_for_envelope,
        payload: SettlementOutcomePayload::ObservedSettlement(observation.clone()),
    })
    .map_err(SubmissionReconcileError::IdempotencyPrimitive)?;
    let store_outcome =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_call_params.plan_params.namespace().clone(),
            stage_key: ctx.payload.stage_key.into_stage_idempotency_key(),
            input_fingerprint: ctx.reclaimed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: ctx.reclaimed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(|err| SubmissionReconcileError::IdempotencyStoreDeclaration(Box::new(err)))?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: ctx.params.outcome_record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.payload.stage_key.scope_kind(),
        record_version: ctx.params.outcome_record_version,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: ctx.payload.execution_context,
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: ctx.reclaimed.active_fencing_token,
                outcome_record: store_outcome,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let settled = invoke_settle_stage_outcome(ctx.deps, ctx.params, call_payload).await?;
    let expect_signed_intent = ctx.params.submission_plan_params.operation_kind()
        == SubmissionOperationKind::SubmitIntent
        && fact_kind == ObservedSettlementFactKind::NoEffectObserved;
    let released_unconsumed_signed_intent = extract_released_signed_intent(
        ctx.params,
        expect_signed_intent,
        settled.released_unconsumed_inputs,
    )?
    .signed_intent;
    let observed_outcome =
        ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
            record_version: ctx.params.outcome_record_version,
            fencing_token: ctx.reclaimed.active_fencing_token,
            settled_at_unix_millis: settled.settled_at_unix_millis,
            observation: observation.clone(),
        })
        .map_err(SubmissionReconcileError::IdempotencyPrimitive)?;
    let outcome_record =
        SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version: ctx.params.outcome_record_version,
            identifier: ctx.params.identifier,
            deduplication_key: ctx.payload.deduplication_key.clone(),
            payload: SubmissionOutcomePayload::ObservedSettlement(observed_outcome),
        })
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
    emit_retention_persisted_setting_event(
        ctx.params
            .store_call_params
            .plan_params
            .timing_policy()
            .retention_duration_millis(),
        settled.retention_expires_at_unix_millis,
    );
    Ok(SubmissionReconcileOutcome::SettledObservedRefusal(
        Box::new(SubmissionReconcileSettledRefusal {
            stage_key: ctx.payload.stage_key,
            active_fencing_token: ctx.reclaimed.active_fencing_token,
            previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
            outcome_record,
            observation,
            settled_at_unix_millis: settled.settled_at_unix_millis,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
            released_unconsumed_signed_intent,
        }),
    ))
}
