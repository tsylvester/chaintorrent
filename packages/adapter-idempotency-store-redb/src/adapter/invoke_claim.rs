//! `ClaimSingleUseOutputs` handler for [`super`].

use at_rest_cipher_port::declaration::AtRestErasureReason;
use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
    ObservedSettlementOutcomeRecord,
};
use idempotency_store_port::error::{
    AlreadyClaimedOutputContext, AlreadyClaimedOutputFromSlotParams, IdempotencyStoreError,
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreStageOperationKind,
    IdempotencyStoreStageSlotKind, OperationScopedReceiptSlot, RecordNotFoundContext,
    RecordNotFoundFromKeyParams, RecordNotSettledContext, RecordNotSettledFromStageLeaseParams,
    RecoveredSingleUseInputs, ReplayedFailureErrorParams, SingleUseOutputCustodyMode,
};
use idempotency_store_port::port::{
    ClaimSingleUseOutputsRequest, IdempotencyStoreOutput, IdempotencyStorePortReturn,
    SettledOutputSlotStatus, SingleUseOutputsClaimedResponse,
};

use super::custody::CustodyContextSpec;
use super::custody_ops::{erase_stored_custody_slot, open_stored_custody_slot};
use super::inner_fs::{ensure_snapshot_loaded, persist_redb_snapshot};
use super::inner_ports::{
    check_call_deadline, lift_persist_failure, lift_pre_custody_cause, post_custody_storage_err,
    pre_custody_receipt_err, pre_custody_refusal_err, pre_custody_storage_err,
};
use super::interface::StoredStageRow;
use super::invoke_stage::OpRunContext;
use super::storage::{read_stage_row, write_stage_row_to_snapshot};

pub(super) async fn handle_claim_single_use_outputs(
    ctx: OpRunContext<'_>,
    req: ClaimSingleUseOutputsRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::ClaimSingleUseOutputs;
    let table_kind = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    let namespace = ctx.plan_params.namespace().clone();

    let snapshot = ensure_snapshot_loaded(ctx.adapter, ctx.call_key)
        .await
        .map_err(|cause| {
            lift_pre_custody_cause(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                cause,
                Vec::new(),
            )
        })?;
    check_call_deadline(
        ctx.adapter,
        ctx.call_key,
        ctx.started_monotonic,
        op,
        table_kind,
    )
    .await
    .map_err(|cause| {
        lift_pre_custody_cause(
            ctx.adapter,
            op,
            Some(table_kind),
            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            cause,
            Vec::new(),
        )
    })?;
    let existing = match read_stage_row(&snapshot, &namespace, req.stage_key) {
        Ok(Some(row)) => row,
        Ok(None) => {
            let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                namespace,
                key: req.stage_key,
            });
            let nf_ctx =
                RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams { record_key });
            return Err(pre_custody_refusal_err(
                op,
                IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
                Vec::new(),
            ));
        }
        Err(kind) => {
            return Err(pre_custody_storage_err(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                kind,
                Vec::new(),
            ));
        }
    };

    let mut settled = match existing {
        StoredStageRow::InFlight(in_flight) => {
            let ns_ctx = RecordNotSettledContext::from_in_flight_stage(
                RecordNotSettledFromStageLeaseParams {
                    lease: in_flight.lease,
                },
            );
            return Err(pre_custody_refusal_err(
                op,
                IdempotencyStorePreCustodyRefusal::RecordNotSettled(Box::new(ns_ctx)),
                Vec::new(),
            ));
        }
        StoredStageRow::Settled(settled) => settled,
    };

    if let ClassifiedOutcomeRecord::ObservedSettlement(observed) =
        ObservedSettlementOutcomeRecord::classify(settled.outcome_record.clone())
    {
        return Err(IdempotencyStoreError::from_replayed_failure(
            ReplayedFailureErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: op,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                observed_outcome: *observed,
            },
        ));
    }

    for requested in &req.requested_slots {
        let Some(entry) = settled
            .output_slot_statuses
            .iter()
            .find(|entry| entry.declaration.slot_index() == requested.slot_index())
        else {
            return Err(pre_custody_receipt_err(
                OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                },
                None,
                Vec::new(),
            ));
        };
        if entry.declaration != *requested {
            return Err(pre_custody_receipt_err(
                OperationScopedReceiptSlot::StageTable {
                    stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                    rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                },
                None,
                Vec::new(),
            ));
        }
        match entry.status {
            SettledOutputSlotStatus::SingleUseUnclaimed => {}
            SettledOutputSlotStatus::SingleUseAlreadyClaimed => {
                let single_use_mode = match entry.declaration.custody_mode() {
                    OutputSlotCustodyMode::PublicSingleUseClaimOnce => {
                        SingleUseOutputCustodyMode::PublicClaimOnce
                    }
                    OutputSlotCustodyMode::EncryptedSingleUseClaimOnce => {
                        SingleUseOutputCustodyMode::EncryptedClaimOnce
                    }
                    OutputSlotCustodyMode::PublicMultiUse
                    | OutputSlotCustodyMode::EncryptedMultiUse => {
                        return Err(pre_custody_receipt_err(
                            OperationScopedReceiptSlot::StageTable {
                                stage_operation:
                                    IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                            },
                            None,
                            Vec::new(),
                        ));
                    }
                };
                let claimed_ctx = AlreadyClaimedOutputContext::from_claimed_slot(
                    AlreadyClaimedOutputFromSlotParams {
                        stage_key: settled.outcome_record.namespaced_stage_key(),
                        slot_index: requested.slot_index(),
                        custody_mode: single_use_mode,
                    },
                );
                return Err(pre_custody_refusal_err(
                    op,
                    IdempotencyStorePreCustodyRefusal::AlreadyClaimedSingleUseOutput(Box::new(
                        claimed_ctx,
                    )),
                    Vec::new(),
                ));
            }
            SettledOutputSlotStatus::MultiUseAvailable => {
                return Err(pre_custody_receipt_err(
                    OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                        rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                    },
                    None,
                    Vec::new(),
                ));
            }
        }
    }

    let settled_output_ctx = CustodyContextSpec::SettledSingleUse {
        stage_key: req.stage_key,
        fencing_token: settled.outcome_record.fencing_token(),
        record_version: settled.outcome_record.record_version(),
    };
    let mut claimed_slots = Vec::with_capacity(req.requested_slots.len());
    let mut to_erase = Vec::with_capacity(req.requested_slots.len());
    for requested in &req.requested_slots {
        let Some(pos) = settled
            .unclaimed_output_slots
            .iter()
            .position(|slot| slot.slot_index == requested.slot_index())
        else {
            return Err(post_custody_storage_err(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                crate::error::RedbStorageFailureKind::CustodyInvariant,
            ));
        };
        let slot = open_stored_custody_slot(
            ctx.adapter,
            ctx.call_key,
            ctx.observed_wall_now,
            op,
            settled_output_ctx,
            &settled.unclaimed_output_slots[pos],
        )
        .await?;
        claimed_slots.push(slot);
        to_erase.push(settled.unclaimed_output_slots[pos].clone());
    }

    for requested in &req.requested_slots {
        settled
            .unclaimed_output_slots
            .retain(|slot| slot.slot_index != requested.slot_index());
        if let Some(entry) = settled
            .output_slot_statuses
            .iter_mut()
            .find(|entry| entry.declaration.slot_index() == requested.slot_index())
        {
            entry.status = SettledOutputSlotStatus::SingleUseAlreadyClaimed;
        }
    }

    let updated_row = StoredStageRow::Settled(settled);
    let new_snapshot = write_stage_row_to_snapshot(&snapshot, req.stage_key, &updated_row)
        .map_err(|kind| {
            post_custody_storage_err(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                kind,
            )
        })?;
    check_call_deadline(
        ctx.adapter,
        ctx.call_key,
        ctx.started_monotonic,
        op,
        table_kind,
    )
    .await
    .map_err(|cause| {
        lift_pre_custody_cause(
            ctx.adapter,
            op,
            Some(table_kind),
            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            cause,
            Vec::new(),
        )
    })?;
    persist_redb_snapshot(ctx.adapter, ctx.call_key, new_snapshot)
        .await
        .map_err(|cause| lift_persist_failure(ctx.adapter, op, Some(table_kind), cause))?;

    for slot in to_erase {
        let _ = erase_stored_custody_slot(
            ctx.adapter,
            ctx.call_key,
            ctx.observed_wall_now,
            op,
            settled_output_ctx,
            AtRestErasureReason::Claimed,
            slot,
        )
        .await;
    }

    Ok(IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
        SingleUseOutputsClaimedResponse {
            output_form: ctx.output_form,
            stage_key: req.stage_key,
            claimed_at_unix_millis: ctx.observed_wall_now,
            claimed_outputs: RecoveredSingleUseInputs::from_custody_slots(claimed_slots),
        },
    )))
}
