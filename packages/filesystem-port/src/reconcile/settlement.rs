//! Data-only `OutputProducts` and `ObservedSettlement(NoEffectObserved)` settlement helpers for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettledOutputSlot, SettledOutputSlotConstructorParams,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeFormParams, ObservedSettlementOutcomeRecord,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, ResumedInFlightStage,
    SettleStageOutcomeRequest,
};

use crate::port::{FilesystemAtomicWriteSettlement, FilesystemOperationOutput, FilesystemOutput};

use super::interface::{
    FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX, FilesystemReconcileContextError,
    FilesystemReconcileError, FilesystemReconciledCommitOutcome, FilesystemSettledNoEffectOutcome,
    ReconcileFilesystemStageSuccessReturn, ReconcileSettleContext, ReconcileTimedOutcome,
    TimedReconcileFailure, TimedReconcileSuccess,
};
use super::probe_and_cleanup::run_optional_staging_cleanup;
use super::telemetry_and_framing::{
    encode_committed_output_summary, encode_no_effect_observed_fact,
    prepare_settlement_single_use_custody, store_output_operation,
};

pub(super) const fn timed_err(
    error: FilesystemReconcileError,
    duration_millis: u64,
) -> TimedReconcileFailure {
    TimedReconcileFailure {
        error,
        duration_millis,
    }
}

pub(super) async fn settle_converged_outcome(
    ctx: ReconcileSettleContext<'_>,
    resumed_stage: ResumedInFlightStage,
    filesystem_output: FilesystemOutput,
) -> ReconcileTimedOutcome {
    let grant_duration = resumed_stage
        .granted_at_unix_millis
        .saturating_sub(ctx.payload.reconcile_started_at_unix_millis);

    let should_cleanup_staging = match filesystem_output.detail() {
        FilesystemOperationOutput::AtomicWriteCommitted(outcome) => {
            outcome.settlement_kind()
                == FilesystemAtomicWriteSettlement::IdempotentExistingTargetMatched
        }
        FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ReadEntry(_)
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => false,
    };

    let superseded_staging_temp_removed = if should_cleanup_staging {
        match run_optional_staging_cleanup(
            ctx.registered,
            ctx.params.optional_staging_cleanup_plan_params,
            ctx.payload,
            resumed_stage.active_fencing_token,
            ctx.prior_staging_key,
        )
        .await
        {
            Ok(removed) => removed,
            Err(err) => return Err(timed_err(err, grant_duration)),
        }
    } else {
        false
    };

    let single_use_output_custody = match prepare_settlement_single_use_custody(
        resumed_stage.in_flight_custody_slots,
        ctx.validated.expected_output_slot,
    ) {
        Ok(slots) => slots,
        Err(err) => return Err(timed_err(err, grant_duration)),
    };

    let encoded_bytes = match encode_committed_output_summary(
        &filesystem_output,
        resumed_stage.active_fencing_token,
    ) {
        Ok(bytes) => bytes,
        Err(err) => return Err(timed_err(err, grant_duration)),
    };
    let settled_slot = match SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX,
        custody_mode: ctx.validated.expected_output_slot.custody_mode(),
        encoded_bytes,
    }) {
        Ok(slot) => slot,
        Err(err) => {
            return Err(timed_err(
                FilesystemReconcileError::IdempotencyPrimitive(err),
                grant_duration,
            ));
        }
    };

    let settled_at_unix_millis = ctx
        .payload
        .reconcile_started_at_unix_millis
        .max(resumed_stage.granted_at_unix_millis)
        .max(ctx.payload.stage_key.issued_at_unix_millis());
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: ctx.validated.finality.outcome_record_version(),
            fencing_token: resumed_stage.active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![settled_slot],
            },
        }) {
            Ok(env) => env,
            Err(err) => {
                return Err(timed_err(
                    FilesystemReconcileError::IdempotencyPrimitive(err),
                    grant_duration,
                ));
            }
        };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_plan_params.namespace().clone(),
            stage_key: ctx.payload.stage_key,
            input_fingerprint: resumed_stage.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed_stage.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![ctx.validated.expected_output_slot],
        }) {
            Ok(rec) => rec,
            Err(err) => {
                return Err(timed_err(
                    FilesystemReconcileError::IdempotencyDeclaration(err),
                    grant_duration,
                ));
            }
        };

    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.payload.stage_key.scope_kind(),
        record_version: ctx.validated.finality.outcome_record_version(),
        outcome_form: ctx.payload.expected_outcome_form.clone(),
        observed_fact_kind: None,
    };
    let store_payload = IdempotencyStorePayload {
        input_form: operation_slots.to_input_form(),
        input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: resumed_stage.active_fencing_token,
            outcome_record: outcome_record.clone(),
            single_use_output_custody,
        })),
    };
    let settle_output = match call_idempotency_store(
        &ctx.deps.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: ctx.params.store_identifier,
            plan_params: ctx.params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.payload.stage_key,
                call_started_at_unix_millis: ctx.payload.reconcile_started_at_unix_millis,
            },
            operation_slots,
            store_payload,
        },
    )
    .await
    {
        Ok(out) => out,
        Err(store_err) => {
            return Err(timed_err(
                FilesystemReconcileError::IdempotencyStore(Box::new(store_err)),
                grant_duration,
            ));
        }
    };

    match settle_output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled_resp) => {
            let duration_millis = settled_resp
                .settled_at_unix_millis
                .saturating_sub(ctx.payload.reconcile_started_at_unix_millis);
            let outcome = ReconcileFilesystemStageSuccessReturn::ReconciledCommitted(Box::new(
                FilesystemReconciledCommitOutcome {
                    stage_key: ctx.payload.stage_key,
                    reclaimed_fencing_token: resumed_stage.active_fencing_token,
                    previous_lapsed_token: resumed_stage.previous_lapsed_token,
                    target_probe: ctx.target_probe,
                    superseded_staging_temp_removed,
                    filesystem_output,
                    outcome_record,
                    settled_at_unix_millis: settled_resp.settled_at_unix_millis,
                    retention_expires_at_unix_millis: settled_resp.retention_expires_at_unix_millis,
                    output_custody_confirmations: settled_resp.output_custody_confirmations,
                },
            ));
            Ok(TimedReconcileSuccess {
                outcome,
                duration_millis,
            })
        }
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(timed_err(
            FilesystemReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation(&other),
            },
            grant_duration,
        )),
    }
}

pub(super) async fn settle_no_effect_observed(
    ctx: ReconcileSettleContext<'_>,
    resumed_stage: ResumedInFlightStage,
) -> ReconcileTimedOutcome {
    let grant_duration = resumed_stage
        .granted_at_unix_millis
        .saturating_sub(ctx.payload.reconcile_started_at_unix_millis);

    let superseded_staging_temp_removed = match run_optional_staging_cleanup(
        ctx.registered,
        ctx.params.optional_staging_cleanup_plan_params,
        ctx.payload,
        resumed_stage.active_fencing_token,
        ctx.prior_staging_key,
    )
    .await
    {
        Ok(removed) => removed,
        Err(err) => return Err(timed_err(err, grant_duration)),
    };

    let observed_fact_bytes = encode_no_effect_observed_fact(
        ctx.params.stage_plan_params.holder_scope(),
        ctx.params.stage_plan_params.operation_kind(),
        ctx.target_probe.probe_state,
        superseded_staging_temp_removed,
        resumed_stage.previous_lapsed_token,
    );
    let observed_at_unix_millis = ctx
        .payload
        .reconcile_started_at_unix_millis
        .max(resumed_stage.granted_at_unix_millis)
        .max(ctx.payload.stage_key.issued_at_unix_millis());

    let observed_settlement =
        match ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis,
            observed_fact_bytes,
        }) {
            Ok(obs) => obs,
            Err(err) => {
                return Err(timed_err(
                    FilesystemReconcileError::IdempotencyPrimitive(err),
                    grant_duration,
                ));
            }
        };
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: ctx.validated.finality.outcome_record_version(),
            fencing_token: resumed_stage.active_fencing_token,
            settled_at_unix_millis: observed_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(observed_settlement),
        }) {
            Ok(env) => env,
            Err(err) => {
                return Err(timed_err(
                    FilesystemReconcileError::IdempotencyPrimitive(err),
                    grant_duration,
                ));
            }
        };
    let raw_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_plan_params.namespace().clone(),
            stage_key: ctx.payload.stage_key,
            input_fingerprint: resumed_stage.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed_stage.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        }) {
            Ok(rec) => rec,
            Err(err) => {
                return Err(timed_err(
                    FilesystemReconcileError::IdempotencyDeclaration(err),
                    grant_duration,
                ));
            }
        };
    let observed_outcome_record =
        match ObservedSettlementOutcomeRecord::classify(raw_record.clone()) {
            ClassifiedOutcomeRecord::ObservedSettlement(obs) => *obs,
            ClassifiedOutcomeRecord::OutputProducts(_) => {
                return Err(timed_err(
                    FilesystemReconcileError::ExecutionContext(
                        FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
                            expected_version: ctx.validated.finality.outcome_record_version(),
                            actual_version: ctx.validated.finality.outcome_record_version(),
                        },
                    ),
                    grant_duration,
                ));
            }
        };
    let observed_outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: ctx.validated.finality.outcome_record_version(),
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );

    drop(resumed_stage.in_flight_custody_slots);

    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.payload.stage_key.scope_kind(),
        record_version: ctx.validated.finality.outcome_record_version(),
        outcome_form: observed_outcome_form,
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
    };
    let store_payload = IdempotencyStorePayload {
        input_form: operation_slots.to_input_form(),
        input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: resumed_stage.active_fencing_token,
            outcome_record: raw_record,
            single_use_output_custody: Vec::new(),
        })),
    };
    let settle_output = match call_idempotency_store(
        &ctx.deps.idempotency_store,
        IdempotencyStoreCallParams {
            identifier: ctx.params.store_identifier,
            plan_params: ctx.params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: ctx.payload.stage_key,
                call_started_at_unix_millis: ctx.payload.reconcile_started_at_unix_millis,
            },
            operation_slots,
            store_payload,
        },
    )
    .await
    {
        Ok(out) => out,
        Err(store_err) => {
            return Err(timed_err(
                FilesystemReconcileError::IdempotencyStore(Box::new(store_err)),
                grant_duration,
            ));
        }
    };

    match settle_output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled_resp) => {
            let duration_millis = settled_resp
                .settled_at_unix_millis
                .saturating_sub(ctx.payload.reconcile_started_at_unix_millis);
            let outcome = ReconcileFilesystemStageSuccessReturn::SettledNoEffect(Box::new(
                FilesystemSettledNoEffectOutcome {
                    stage_key: ctx.payload.stage_key,
                    reclaimed_fencing_token: resumed_stage.active_fencing_token,
                    previous_lapsed_token: resumed_stage.previous_lapsed_token,
                    target_probe: ctx.target_probe,
                    superseded_staging_temp_removed,
                    observed_outcome_record,
                    settled_at_unix_millis: settled_resp.settled_at_unix_millis,
                    retention_expires_at_unix_millis: settled_resp.retention_expires_at_unix_millis,
                    released_unconsumed_inputs: settled_resp.released_unconsumed_inputs,
                },
            ));
            Ok(TimedReconcileSuccess {
                outcome,
                duration_millis,
            })
        }
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(timed_err(
            FilesystemReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation(&other),
            },
            grant_duration,
        )),
    }
}
