//! `SettleStageOutcome` handler for [`super`].

use at_rest_cipher_port::declaration::AtRestErasureReason;
use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeKind,
    SettlementOutcomePayload,
};
use idempotency_store_port::declaration::{
    ClassifiedFencingCheck, ClassifiedStagePayload, FencingCheckFromRecordKeyParams,
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, NamespacedFencingCheck,
    NamespacedRecordKey, NamespacedRecordKeyPartsParams, NonCurrentFencingWitness,
    StagePayloadComparison, StagePayloadFromStageKeyParams, StagePayloadMismatchWitness,
};
use idempotency_store_port::error::{
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreStageOperationKind,
    IdempotencyStoreStageSlotKind, IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchFromWitnessParams, OperationScopedReceiptSlot, RecordAlreadySettledContext,
    RecordAlreadySettledFromRecordParams, RecordNotFoundContext, RecordNotFoundFromKeyParams,
    RecoveredSingleUseInputs, SettledRecordConflictSource, SupersededFencingTokenContext,
    SupersededTokenFromWitnessParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, IdempotencyStorePortReturn, SettleStageOutcomeRequest,
    SettledOutputSlotClaimEntry, SettledOutputSlotStatus, StageOutcomeSettledResponse,
};

use super::custody::{CustodyContextSpec, seal_custody_batch};
use super::custody_ops::{
    erase_stored_custody_slot, open_all_stored_slots, rollback_sealed_batch_to_slots,
};
use super::inner_fs::{ensure_snapshot_loaded, persist_redb_snapshot};
use super::inner_ports::{
    cause_admits_pre_custody_recovery, check_call_deadline, lift_post_custody_cause,
    lift_pre_custody_cause, post_custody_disposition_for_cause, post_custody_storage_err,
    pre_custody_receipt_err, pre_custody_refusal_err, pre_custody_storage_err,
};
use super::interface::{StoredSettledStageRow, StoredStageRow};
use super::invoke_stage::{OpRunContext, outcome_record_compatible_with_expected_form};
use super::storage::{read_stage_row, write_stage_row_to_snapshot};

pub(super) async fn handle_settle_stage_outcome(
    ctx: OpRunContext<'_>,
    req: SettleStageOutcomeRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::SettleStageOutcome;
    let table_kind = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    let namespace = ctx.plan_params.namespace().clone();
    let stage_key = req.outcome_record.stage_key();
    let timing = ctx.plan_params.timing_policy();

    let snapshot = match ensure_snapshot_loaded(ctx.adapter, ctx.call_key).await {
        Ok(s) => s,
        Err(cause) => {
            return Err(lift_pre_custody_cause(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                cause,
                req.single_use_output_custody,
            ));
        }
    };
    if let Err(cause) = check_call_deadline(
        ctx.adapter,
        ctx.call_key,
        ctx.started_monotonic,
        op,
        table_kind,
    )
    .await
    {
        return Err(lift_pre_custody_cause(
            ctx.adapter,
            op,
            Some(table_kind),
            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            cause,
            req.single_use_output_custody,
        ));
    }
    let existing = match read_stage_row(&snapshot, &namespace, stage_key) {
        Ok(Some(row)) => row,
        Ok(None) => {
            let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                namespace,
                key: stage_key,
            });
            let nf_ctx =
                RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams { record_key });
            return Err(pre_custody_refusal_err(
                op,
                IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
                req.single_use_output_custody,
            ));
        }
        Err(kind) => {
            return Err(pre_custody_storage_err(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                kind,
                req.single_use_output_custody,
            ));
        }
    };

    let in_flight = match existing {
        StoredStageRow::Settled(settled) => {
            let already_ctx = RecordAlreadySettledContext::from_settled_record(
                RecordAlreadySettledFromRecordParams {
                    source: SettledRecordConflictSource::StageOutcome(Box::new(
                        settled.outcome_record.clone(),
                    )),
                },
            );
            return Err(pre_custody_refusal_err(
                op,
                IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(already_ctx)),
                req.single_use_output_custody,
            ));
        }
        StoredStageRow::InFlight(in_flight) => in_flight,
    };

    let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
        namespace,
        key: stage_key,
    });
    let fencing_check = NamespacedFencingCheck::from_record_key(FencingCheckFromRecordKeyParams {
        record_key,
        presented_token: req.fencing_token,
        current_grant: in_flight.lease.active_fencing_token(),
    });
    if let ClassifiedFencingCheck::RejectedNonCurrent(witness) =
        NonCurrentFencingWitness::classify(fencing_check)
    {
        let sup_ctx = SupersededFencingTokenContext::from_non_current_witness(
            SupersededTokenFromWitnessParams { witness },
        );
        return Err(pre_custody_refusal_err(
            op,
            IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(sup_ctx)),
            req.single_use_output_custody,
        ));
    }

    let cmp = StagePayloadComparison::from_stage_key(StagePayloadFromStageKeyParams {
        stage_key: in_flight.lease.namespaced_stage_key().clone(),
        recorded_fingerprint: in_flight.input_fingerprint.composite_fingerprint(),
        presented_fingerprint: req.outcome_record.input_fingerprint(),
        recorded_deduplication: in_flight.deduplication_identity.clone(),
        presented_deduplication: req.outcome_record.deduplication_identity().cloned(),
    });
    if let ClassifiedStagePayload::Mismatched(witness) = StagePayloadMismatchWitness::classify(cmp)
    {
        let mismatch_ctx =
            KeyPayloadMismatchContext::from_mismatch_witness(KeyPayloadMismatchFromWitnessParams {
                witness: *witness,
            });
        return Err(pre_custody_refusal_err(
            op,
            IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(mismatch_ctx)),
            req.single_use_output_custody,
        ));
    }

    if !outcome_record_compatible_with_expected_form(
        &req.outcome_record,
        &in_flight.expected_outcome_form,
    ) {
        return Err(pre_custody_receipt_err(
            OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
            },
            None,
            req.single_use_output_custody,
        ));
    }

    let settled_at_unix_millis = req
        .outcome_record
        .settled_at_unix_millis()
        .max(ctx.observed_wall_now);
    let retention_expires_at_unix_millis =
        match timing.retention_expires_at_unix_millis(settled_at_unix_millis) {
            Ok(deadline) => deadline,
            Err(err) => {
                return Err(pre_custody_receipt_err(
                    OperationScopedReceiptSlot::Universal {
                        operation_kind: op,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                    },
                    Some(err),
                    req.single_use_output_custody,
                ));
            }
        };

    let (outcome_kind, observed_fact_kind) = match req.outcome_record.envelope().payload() {
        SettlementOutcomePayload::OutputProducts { .. } => {
            (SettlementOutcomeKind::OutputProducts, None)
        }
        SettlementOutcomePayload::ObservedSettlement(obs) => (
            SettlementOutcomeKind::ObservedServiceSettlement,
            Some(obs.fact_kind()),
        ),
    };

    let in_flight_ctx = CustodyContextSpec::InFlight {
        stage_key,
        fencing_token: in_flight.lease.active_fencing_token(),
        input_fingerprint: in_flight.input_fingerprint.composite_fingerprint(),
    };
    let released_slots = if observed_fact_kind == Some(ObservedSettlementFactKind::NoEffectObserved)
    {
        open_all_stored_slots(
            ctx.adapter,
            ctx.call_key,
            ctx.observed_wall_now,
            op,
            in_flight_ctx,
            &in_flight.custody_slots,
        )
        .await?
    } else {
        Vec::new()
    };

    let settled_output_ctx = CustodyContextSpec::SettledSingleUse {
        stage_key,
        fencing_token: req.fencing_token,
        record_version: req.outcome_record.record_version(),
    };
    let sealed_outputs = seal_custody_batch(
        ctx.adapter,
        ctx.call_key,
        ctx.observed_wall_now,
        op,
        settled_output_ctx,
        req.single_use_output_custody,
    )
    .await?;

    let output_slot_statuses: Vec<SettledOutputSlotClaimEntry> = req
        .outcome_record
        .output_slot_declarations()
        .iter()
        .copied()
        .map(|declaration| {
            let status = if declaration.custody_mode().is_single_use() {
                SettledOutputSlotStatus::SingleUseUnclaimed
            } else {
                SettledOutputSlotStatus::MultiUseAvailable
            };
            SettledOutputSlotClaimEntry {
                declaration,
                status,
            }
        })
        .collect();
    let encrypted_multi_use_slot_count = u32::try_from(
        req.outcome_record
            .output_slot_declarations()
            .iter()
            .filter(|decl| decl.custody_mode() == OutputSlotCustodyMode::EncryptedMultiUse)
            .count(),
    )
    .unwrap_or(u32::MAX);

    let settled_row = StoredStageRow::Settled(Box::new(StoredSettledStageRow {
        outcome_record: req.outcome_record,
        retention_expires_at_unix_millis,
        output_slot_statuses,
        unclaimed_output_slots: sealed_outputs.stored_slots.clone(),
        encrypted_multi_use_slot_count,
    }));
    let new_snapshot = match write_stage_row_to_snapshot(&snapshot, stage_key, &settled_row) {
        Ok(bytes) => bytes,
        Err(kind) => {
            let recovered = rollback_sealed_batch_to_slots(
                ctx.adapter,
                ctx.call_key,
                ctx.observed_wall_now,
                settled_output_ctx,
                sealed_outputs.stored_slots,
            )
            .await;
            return Err(match recovered {
                Ok(slots) => pre_custody_storage_err(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    kind,
                    slots,
                ),
                Err(_) => post_custody_storage_err(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                    kind,
                ),
            });
        }
    };

    if let Err(cause) = check_call_deadline(
        ctx.adapter,
        ctx.call_key,
        ctx.started_monotonic,
        op,
        table_kind,
    )
    .await
    {
        let recovered = rollback_sealed_batch_to_slots(
            ctx.adapter,
            ctx.call_key,
            ctx.observed_wall_now,
            settled_output_ctx,
            sealed_outputs.stored_slots,
        )
        .await;
        return Err(match recovered {
            Ok(slots) => lift_pre_custody_cause(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                cause,
                slots,
            ),
            Err(_) => lift_post_custody_cause(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                cause,
            ),
        });
    }

    if let Err(cause) = persist_redb_snapshot(ctx.adapter, ctx.call_key, new_snapshot).await {
        if !cause_admits_pre_custody_recovery(&cause) {
            let disp = post_custody_disposition_for_cause(&cause);
            return Err(lift_post_custody_cause(
                ctx.adapter,
                op,
                Some(table_kind),
                disp,
                cause,
            ));
        }
        let recovered = rollback_sealed_batch_to_slots(
            ctx.adapter,
            ctx.call_key,
            ctx.observed_wall_now,
            settled_output_ctx,
            sealed_outputs.stored_slots,
        )
        .await;
        return Err(match recovered {
            Ok(slots) => lift_pre_custody_cause(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                cause,
                slots,
            ),
            Err(_) => lift_post_custody_cause(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                cause,
            ),
        });
    }

    // Durable settlement committed: erase persisted in-flight input custody slots via AtRestErasureReason::Claimed
    for old_slot in in_flight.custody_slots {
        let _ = erase_stored_custody_slot(
            ctx.adapter,
            ctx.call_key,
            ctx.observed_wall_now,
            op,
            in_flight_ctx,
            AtRestErasureReason::Claimed,
            old_slot,
        )
        .await;
    }

    Ok(IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
        StageOutcomeSettledResponse {
            output_form: ctx.output_form,
            stage_key,
            settled_fencing_token: req.fencing_token,
            outcome_kind,
            observed_fact_kind,
            settled_at_unix_millis,
            retention_expires_at_unix_millis,
            output_custody_confirmations: sealed_outputs.confirmations,
            released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(
                released_slots,
            ),
        },
    )))
}
