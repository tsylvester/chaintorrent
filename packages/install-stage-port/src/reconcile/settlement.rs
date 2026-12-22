//! Fenced `SettleStageOutcome` helpers (`OutputProducts` and data-only `ObservedServiceSettlement`), fencing-barrier classification, and `IInstallStagePort::invoke` error disposition handling for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedSettlementOutcome,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{IdempotencyStoreCallPayload, call_idempotency_store};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyOutcomeRecordFormConstructorParams,
    IdempotencyStoreOperationKind, MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreRefusalDetail, RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, ResumedInFlightStage, SettleStageOutcomeRequest,
};

use crate::acceptance::InstallStageOutputForms;
use crate::error::{InstallStageDisposition, InstallStageError, InstallStageRefusalDetail};
use crate::port::InstallStageOutput;

use super::instrumentation::emit_retryable_failure_setting_event;
use super::interface::{
    EscalationNeededEntry, FencingSupersededEntry, InstallStageEscalationReason,
    InstallStageOutputConformanceFailure, InstallStageReconcileDeps,
    InstallStageReconcileEntryOutcome, InstallStageReconcileError, InstallStageReconcileParams,
    InstallStageReconcilePayload, InstallStageReconcileRegisteredMember, LiveLeaseSkippedEntry,
    ReconciledFailureEntry, ReconciledOutputEntry, RetryableFailureEntry,
};
use super::validation::expect_stage_outcome_settled;

pub(super) struct ReconcileKeyContext<'a> {
    pub(super) deps: &'a InstallStageReconcileDeps,
    pub(super) params: &'a InstallStageReconcileParams,
    pub(super) payload: &'a InstallStageReconcilePayload,
    pub(super) registered_member: &'a InstallStageReconcileRegisteredMember,
    pub(super) admitted_outputs: &'a InstallStageOutputForms,
}

pub(super) fn update_latest_timestamp(slot: &mut Option<u64>, observed: u64) {
    *slot = Some(slot.map_or(observed, |current| current.max(observed)));
}

fn classify_settle_store_error(
    execution_key: ExecutionStageIdempotencyKey,
    reclaimed_fencing_token: FencingToken,
    store_err: IdempotencyStoreError,
) -> InstallStageReconcileEntryOutcome {
    let stage_key = execution_key.into_stage_idempotency_key();
    match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::SupersededFencingToken(ctx)) => {
            InstallStageReconcileEntryOutcome::FencingSuperseded(FencingSupersededEntry {
                stage_key: execution_key,
                reclaimed_fencing_token,
                superseding_fencing_token: Some(ctx.current_grant()),
            })
        }
        Some(IdempotencyStoreRefusalDetail::LeaseLapsed(_)) => {
            InstallStageReconcileEntryOutcome::FencingSuperseded(FencingSupersededEntry {
                stage_key: execution_key,
                reclaimed_fencing_token,
                superseding_fencing_token: None,
            })
        }
        Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(ctx)) => {
            InstallStageReconcileEntryOutcome::FencingSuperseded(FencingSupersededEntry {
                stage_key: execution_key,
                reclaimed_fencing_token,
                superseding_fencing_token: Some(ctx.settled_fencing_token()),
            })
        }
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
            | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
            | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
        )
        | None => {
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(reclaimed_fencing_token),
                reason: InstallStageEscalationReason::StoreProtocolError {
                    operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                    source: Box::new(store_err),
                },
            }))
        }
    }
}

pub(super) async fn settle_output_products(
    ctx: &ReconcileKeyContext<'_>,
    execution_key: ExecutionStageIdempotencyKey,
    resumed: &ResumedInFlightStage,
    output: InstallStageOutput,
    envelope: SettlementOutcomeEnvelope,
    latest_timestamp: &mut Option<u64>,
) -> Result<InstallStageReconcileEntryOutcome, InstallStageReconcileError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let reclaimed_token = resumed.active_fencing_token;
    let output_slot_declarations: Vec<OutcomeOutputSlotDeclaration> = match envelope.payload() {
        SettlementOutcomePayload::OutputProducts { slots } => slots
            .iter()
            .map(|slot| {
                OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
                    slot_index: slot.slot_index(),
                    slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                        MultiUseOutputCustodyMode::PublicCanonical,
                    ),
                })
            })
            .collect(),
        SettlementOutcomePayload::ObservedSettlement(_) => Vec::new(),
    };
    let Ok(outcome_form) =
        IdempotencyOutcomeRecordForm::try_new(IdempotencyOutcomeRecordFormConstructorParams {
            minimum_record_version: ctx.admitted_outputs.outcome_record_version,
            arm_form: IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: output_slot_declarations.clone(),
            },
        })
    else {
        return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(reclaimed_token),
                reason: InstallStageEscalationReason::OutputConformanceRejected {
                    check: InstallStageOutputConformanceFailure::OutputSlotSetMismatch,
                },
            }),
        ));
    };
    let envelope_settled_at = envelope.settled_at_unix_millis();
    let Ok(outcome_record) =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_call_params.plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations,
        })
    else {
        return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(reclaimed_token),
                reason: InstallStageEscalationReason::OutputConformanceRejected {
                    check: InstallStageOutputConformanceFailure::SettlementPrecedesKeyIssue,
                },
            }),
        ));
    };

    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: ctx.admitted_outputs.outcome_record_version,
        outcome_form,
        observed_fact_kind: None,
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: ctx.payload.execution_context,
        operation_slots: op_slots.clone(),
        store_payload: IdempotencyStorePayload {
            input_form: op_slots.to_input_form(),
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: reclaimed_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    match call_idempotency_store(
        &ctx.deps.idempotency_store,
        ctx.params.store_call_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(store_output) => {
            let settled_resp = expect_stage_outcome_settled(store_output)?;
            update_latest_timestamp(latest_timestamp, settled_resp.settled_at_unix_millis);
            Ok(InstallStageReconcileEntryOutcome::ReconciledOutput(
                Box::new(ReconciledOutputEntry {
                    stage_key: execution_key,
                    previous_lapsed_token: resumed.previous_lapsed_token,
                    authoritative_fencing_token: reclaimed_token,
                    output,
                    settled_at_unix_millis: settled_resp.settled_at_unix_millis,
                    retention_expires_at_unix_millis: Some(
                        settled_resp.retention_expires_at_unix_millis,
                    ),
                    already_settled_by_port: false,
                }),
            ))
        }
        Err(store_err) => {
            if let Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(already)) =
                store_err.refusal_detail()
                && already.settled_fencing_token() == reclaimed_token
            {
                let settled_ts = already.settled_at_unix_millis();
                update_latest_timestamp(latest_timestamp, settled_ts.max(envelope_settled_at));
                return Ok(InstallStageReconcileEntryOutcome::ReconciledOutput(
                    Box::new(ReconciledOutputEntry {
                        stage_key: execution_key,
                        previous_lapsed_token: resumed.previous_lapsed_token,
                        authoritative_fencing_token: reclaimed_token,
                        output,
                        settled_at_unix_millis: settled_ts,
                        retention_expires_at_unix_millis: None,
                        already_settled_by_port: true,
                    }),
                ));
            }
            Ok(classify_settle_store_error(
                execution_key,
                reclaimed_token,
                store_err,
            ))
        }
    }
}

pub(super) async fn settle_observed_failure(
    ctx: &ReconcileKeyContext<'_>,
    execution_key: ExecutionStageIdempotencyKey,
    resumed: &ResumedInFlightStage,
    observed_outcome: ObservedSettlementOutcome,
    latest_timestamp: &mut Option<u64>,
) -> Result<InstallStageReconcileEntryOutcome, InstallStageReconcileError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let reclaimed_token = resumed.active_fencing_token;
    let fact_kind = observed_outcome.observation().fact_kind();
    let observed_settled_at = observed_outcome.settled_at_unix_millis();

    let Ok(envelope) =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: observed_outcome.record_version(),
            fencing_token: reclaimed_token,
            settled_at_unix_millis: observed_settled_at,
            payload: SettlementOutcomePayload::ObservedSettlement(
                observed_outcome.observation().clone(),
            ),
        })
    else {
        return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(reclaimed_token),
                reason: InstallStageEscalationReason::OutputConformanceRejected {
                    check: InstallStageOutputConformanceFailure::SettlementPrecedesKeyIssue,
                },
            }),
        ));
    };
    let Ok(outcome_record) =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_call_params.plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        })
    else {
        return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
            Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(reclaimed_token),
                reason: InstallStageEscalationReason::OutputConformanceRejected {
                    check: InstallStageOutputConformanceFailure::SettlementPrecedesKeyIssue,
                },
            }),
        ));
    };
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: ctx.admitted_outputs.outcome_record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let op_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: ctx.admitted_outputs.outcome_record_version,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: ctx.payload.execution_context,
        operation_slots: op_slots.clone(),
        store_payload: IdempotencyStorePayload {
            input_form: op_slots.to_input_form(),
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: reclaimed_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    match call_idempotency_store(
        &ctx.deps.idempotency_store,
        ctx.params.store_call_params.clone(),
        call_payload,
    )
    .await
    {
        Ok(output) => {
            let settled_resp = expect_stage_outcome_settled(output)?;
            update_latest_timestamp(latest_timestamp, settled_resp.settled_at_unix_millis);
            Ok(InstallStageReconcileEntryOutcome::ReconciledFailure(
                Box::new(ReconciledFailureEntry {
                    stage_key: execution_key,
                    previous_lapsed_token: resumed.previous_lapsed_token,
                    authoritative_fencing_token: reclaimed_token,
                    observed_outcome,
                    retention_expires_at_unix_millis: Some(
                        settled_resp.retention_expires_at_unix_millis,
                    ),
                    already_settled_by_port: false,
                    released_unconsumed_inputs: settled_resp.released_unconsumed_inputs,
                }),
            ))
        }
        Err(store_err) => {
            if let Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(already)) =
                store_err.refusal_detail()
                && already.settled_fencing_token() == reclaimed_token
            {
                let settled_ts = already.settled_at_unix_millis();
                update_latest_timestamp(latest_timestamp, settled_ts.max(observed_settled_at));
                return Ok(InstallStageReconcileEntryOutcome::ReconciledFailure(
                    Box::new(ReconciledFailureEntry {
                        stage_key: execution_key,
                        previous_lapsed_token: resumed.previous_lapsed_token,
                        authoritative_fencing_token: reclaimed_token,
                        observed_outcome,
                        retention_expires_at_unix_millis: None,
                        already_settled_by_port: true,
                        released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(
                            Vec::new(),
                        ),
                    }),
                ));
            }
            Ok(classify_settle_store_error(
                execution_key,
                reclaimed_token,
                store_err,
            ))
        }
    }
}

pub(super) async fn handle_stage_error(
    ctx: &ReconcileKeyContext<'_>,
    execution_key: ExecutionStageIdempotencyKey,
    resumed: &ResumedInFlightStage,
    stage_error: InstallStageError,
    latest_timestamp: &mut Option<u64>,
) -> Result<InstallStageReconcileEntryOutcome, InstallStageReconcileError> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let reclaimed_token = resumed.active_fencing_token;
    match stage_error.refusal_detail() {
        Some(InstallStageRefusalDetail::LiveLeaseConflict) => {
            return Ok(InstallStageReconcileEntryOutcome::LiveLeaseSkipped(
                LiveLeaseSkippedEntry {
                    stage_key: execution_key,
                    active_fencing_token: None,
                    lease_expires_at_unix_millis: None,
                },
            ));
        }
        Some(InstallStageRefusalDetail::KeyPayloadMismatch) => {
            return Ok(InstallStageReconcileEntryOutcome::EscalationNeeded(
                Box::new(EscalationNeededEntry {
                    stage_key,
                    reclaimed_fencing_token: Some(reclaimed_token),
                    reason: InstallStageEscalationReason::KeyPayloadMismatch { stage_key },
                }),
            ));
        }
        Some(InstallStageRefusalDetail::ReplayedFailure { outcome }) => {
            if outcome.fencing_token() == reclaimed_token
                && outcome.record_version() == ctx.admitted_outputs.outcome_record_version
                && outcome.settled_at_unix_millis() >= execution_key.issued_at_unix_millis()
            {
                let owned_outcome = outcome.clone();
                return settle_observed_failure(
                    ctx,
                    execution_key,
                    resumed,
                    owned_outcome,
                    latest_timestamp,
                )
                .await;
            }
        }
        Some(
            InstallStageRefusalDetail::ReceiptFormRefusal { .. }
            | InstallStageRefusalDetail::UnselectedIdentifier { .. }
            | InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => {}
    }

    match stage_error.disposition() {
        InstallStageDisposition::PreEffectFailure
        | InstallStageDisposition::AmbiguousInFlightFailure => {
            emit_retryable_failure_setting_event(
                ctx.params
                    .stage_acceptance_params
                    .stage_params
                    .checkpoint_lease_ttl_millis(),
                reclaimed_token,
                stage_error.disposition().name(),
            );
            Ok(InstallStageReconcileEntryOutcome::RetryableFailure(
                Box::new(RetryableFailureEntry {
                    stage_key: execution_key,
                    previous_lapsed_token: resumed.previous_lapsed_token,
                    reclaimed_fencing_token: reclaimed_token,
                    stage_error,
                }),
            ))
        }
        InstallStageDisposition::ValueRefusal => Ok(
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(reclaimed_token),
                reason: InstallStageEscalationReason::StageValueRefusal {
                    source: Box::new(stage_error),
                },
            })),
        ),
        InstallStageDisposition::SettledPostEffectFailure => Ok(
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(EscalationNeededEntry {
                stage_key,
                reclaimed_fencing_token: Some(reclaimed_token),
                reason: InstallStageEscalationReason::StagePostEffectFailure {
                    source: Box::new(stage_error),
                },
            })),
        ),
    }
}
