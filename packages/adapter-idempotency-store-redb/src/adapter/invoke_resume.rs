//! `ResumeStageByKey` and `RenewStageLease` handlers for [`super`].

use at_rest_cipher_port::declaration::AtRestErasureReason;
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use idempotency_store_port::declaration::{
    ClassifiedFencingCheck, ClassifiedStageLease, ClassifiedStagePayload,
    FencingCheckFromRecordKeyParams, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, InFlightRecordLease, LapsedRecordLease, LapsedStageLease,
    NamespacedFencingCheck, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
    NonCurrentFencingWitness, ObserveStageLeaseParams, ObservedStageLease,
    SingleUseCustodySlotForm, StageLeaseGrantParams, StagePayloadComparison,
    StagePayloadFromStageKeyParams, StagePayloadMismatchWitness,
};
use idempotency_store_port::error::{
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreStageOperationKind,
    IdempotencyStoreStageSlotKind, IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchFromWitnessParams, LeaseLapsedContext, LeaseLapsedFromWitnessParams,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams, OperationScopedReceiptSlot,
    RecordAlreadySettledContext, RecordAlreadySettledFromRecordParams, RecordNotFoundContext,
    RecordNotFoundFromKeyParams, SettledRecordConflictSource, SupersededFencingTokenContext,
    SupersededTokenFromWitnessParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, IdempotencyStorePortReturn, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, ResumedInFlightStage, StageLeaseRenewedResponse, StageResumeDecision,
    StageResumedOrReplayResponse,
};

use super::custody::CustodyContextSpec;
use super::custody_ops::{erase_stored_custody_slot, reclaim_and_reseal_in_flight_slots};
use super::inner_fs::{ensure_snapshot_loaded, persist_redb_snapshot};
use super::inner_ports::{
    cause_admits_pre_custody_recovery, check_call_deadline, emit_setting_event,
    lift_persist_failure, lift_post_custody_cause, lift_pre_custody_cause,
    post_custody_disposition_for_cause, post_custody_storage_err, pre_custody_primitive_err,
    pre_custody_receipt_err, pre_custody_refusal_err, pre_custody_storage_err,
};
use super::interface::StoredStageRow;
use super::invoke_stage::{
    OpRunContext, outcome_record_compatible_with_expected_form, replay_settled_stage,
};
use super::storage::{read_stage_row, write_stage_row_to_snapshot};

pub(super) async fn handle_resume_stage_by_key(
    ctx: OpRunContext<'_>,
    req: ResumeStageByKeyRequest,
    expected_custody_forms: &[SingleUseCustodySlotForm],
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::ResumeStageByKey;
    let table_kind = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    let namespace = ctx.plan_params.namespace().clone();
    let timing = ctx.plan_params.timing_policy();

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

    if let Some(expected_fp) = req.expected_fingerprint {
        let (recorded_fp, recorded_dedup, ns_stage_key) = match &existing {
            StoredStageRow::InFlight(in_flight) => (
                in_flight.input_fingerprint.composite_fingerprint(),
                in_flight.deduplication_identity.clone(),
                in_flight.lease.namespaced_stage_key().clone(),
            ),
            StoredStageRow::Settled(settled) => (
                settled.outcome_record.input_fingerprint(),
                settled.outcome_record.deduplication_identity().cloned(),
                settled.outcome_record.namespaced_stage_key(),
            ),
        };
        let cmp = StagePayloadComparison::from_stage_key(StagePayloadFromStageKeyParams {
            stage_key: ns_stage_key,
            recorded_fingerprint: recorded_fp,
            presented_fingerprint: expected_fp,
            recorded_deduplication: recorded_dedup.clone(),
            presented_deduplication: recorded_dedup,
        });
        if let ClassifiedStagePayload::Mismatched(witness) =
            StagePayloadMismatchWitness::classify(cmp)
        {
            let mismatch_ctx = KeyPayloadMismatchContext::from_mismatch_witness(
                KeyPayloadMismatchFromWitnessParams { witness: *witness },
            );
            return Err(pre_custody_refusal_err(
                op,
                IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(mismatch_ctx)),
                Vec::new(),
            ));
        }
    }

    match existing {
        StoredStageRow::Settled(settled) => {
            if !outcome_record_compatible_with_expected_form(
                &settled.outcome_record,
                expected_outcome_form,
            ) {
                return Err(pre_custody_receipt_err(
                    OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
                        rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    None,
                    Vec::new(),
                ));
            }
            let replay = replay_settled_stage(&settled, op)?;
            Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                StageResumedOrReplayResponse {
                    output_form: ctx.output_form,
                    decision: StageResumeDecision::SettledReplay(Box::new(replay)),
                },
            )))
        }
        StoredStageRow::InFlight(mut in_flight) => {
            if &in_flight.expected_outcome_form != expected_outcome_form {
                return Err(pre_custody_receipt_err(
                    OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
                        rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    None,
                    Vec::new(),
                ));
            }
            let persisted_forms: Vec<SingleUseCustodySlotForm> = in_flight
                .custody_slots
                .iter()
                .map(|slot| slot.slot_form)
                .collect();
            if persisted_forms != expected_custody_forms {
                return Err(pre_custody_receipt_err(
                    OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
                        rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                    },
                    None,
                    Vec::new(),
                ));
            }
            let observed = ObservedStageLease::from_lease(ObserveStageLeaseParams {
                lease: in_flight.lease.clone(),
                observed_at_unix_millis: ctx.observed_wall_now,
            });
            let lapsed = match LapsedStageLease::classify(observed) {
                ClassifiedStageLease::Live(live) => {
                    let live_ctx = LiveLeaseConflictContext::from_in_flight_lease(
                        LiveLeaseConflictFromLeaseParams {
                            lease: InFlightRecordLease::Stage(live),
                        },
                    );
                    return Err(pre_custody_refusal_err(
                        op,
                        IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(live_ctx)),
                        Vec::new(),
                    ));
                }
                ClassifiedStageLease::Lapsed(lapsed) => lapsed,
            };

            let prior = lapsed.lapsed_fencing_token();
            let Ok(advanced) = prior.advance() else {
                return Err(pre_custody_primitive_err(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    IdempotencyPrimitiveError::FencingTokenOverflow,
                    Vec::new(),
                ));
            };
            let granted_at_unix_millis = ctx
                .observed_wall_now
                .max(req.stage_key.issued_at_unix_millis());
            let new_lease = match timing.grant_stage_lease(StageLeaseGrantParams {
                stage_key: in_flight.lease.namespaced_stage_key().clone(),
                active_fencing_token: advanced,
                granted_at_unix_millis,
            }) {
                Ok(lease) => lease,
                Err(err) => {
                    return Err(pre_custody_receipt_err(
                        OperationScopedReceiptSlot::Universal {
                            operation_kind: op,
                            rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                        },
                        Some(err),
                        Vec::new(),
                    ));
                }
            };
            let old_spec = CustodyContextSpec::InFlight {
                stage_key: req.stage_key,
                fencing_token: prior,
                input_fingerprint: in_flight.input_fingerprint.composite_fingerprint(),
            };
            let new_spec = CustodyContextSpec::InFlight {
                stage_key: req.stage_key,
                fencing_token: advanced,
                input_fingerprint: in_flight.input_fingerprint.composite_fingerprint(),
            };
            let old_slots = in_flight.custody_slots.clone();
            let (resealed_slots, returned_slots) = reclaim_and_reseal_in_flight_slots(
                ctx.adapter,
                ctx.call_key,
                ctx.observed_wall_now,
                old_spec,
                new_spec,
                &old_slots,
            )
            .await?;

            let lease_expires_at_unix_millis = new_lease.lease_expires_at_unix_millis();
            in_flight.lease = new_lease;
            in_flight.custody_slots = resealed_slots.clone();
            let recorded_fingerprint = in_flight.input_fingerprint.clone();
            let recorded_deduplication = in_flight.deduplication_identity.clone();
            let updated_row = StoredStageRow::InFlight(in_flight);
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
            if let Err(cause) = check_call_deadline(
                ctx.adapter,
                ctx.call_key,
                ctx.started_monotonic,
                op,
                table_kind,
            )
            .await
            {
                for resealed_slot in resealed_slots {
                    let _ = erase_stored_custody_slot(
                        ctx.adapter,
                        ctx.call_key,
                        ctx.observed_wall_now,
                        op,
                        new_spec,
                        AtRestErasureReason::CompensationPurged,
                        resealed_slot,
                    )
                    .await;
                }
                return Err(lift_pre_custody_cause(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    cause,
                    Vec::new(),
                ));
            }
            if let Err(cause) = persist_redb_snapshot(ctx.adapter, ctx.call_key, new_snapshot).await
            {
                if cause_admits_pre_custody_recovery(&cause) {
                    for resealed_slot in resealed_slots {
                        let _ = erase_stored_custody_slot(
                            ctx.adapter,
                            ctx.call_key,
                            ctx.observed_wall_now,
                            op,
                            new_spec,
                            AtRestErasureReason::CompensationPurged,
                            resealed_slot,
                        )
                        .await;
                    }
                    return Err(lift_pre_custody_cause(
                        ctx.adapter,
                        op,
                        Some(table_kind),
                        IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                        cause,
                        Vec::new(),
                    ));
                }
                let disp = post_custody_disposition_for_cause(&cause);
                return Err(lift_post_custody_cause(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    disp,
                    cause,
                ));
            }
            for old_slot in old_slots {
                let _ = erase_stored_custody_slot(
                    ctx.adapter,
                    ctx.call_key,
                    ctx.observed_wall_now,
                    op,
                    old_spec,
                    AtRestErasureReason::LeaseExpired,
                    old_slot,
                )
                .await;
            }
            emit_setting_event("lease_duration_millis", op, table_kind);

            Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                StageResumedOrReplayResponse {
                    output_form: ctx.output_form,
                    decision: StageResumeDecision::ReclaimedInFlight(Box::new(
                        ResumedInFlightStage {
                            stage_key: req.stage_key,
                            active_fencing_token: advanced,
                            previous_lapsed_token: prior,
                            granted_at_unix_millis,
                            lease_expires_at_unix_millis,
                            recorded_fingerprint,
                            recorded_deduplication,
                            in_flight_custody_slots: returned_slots,
                        },
                    )),
                },
            )))
        }
    }
}

pub(super) async fn handle_renew_stage_lease(
    ctx: OpRunContext<'_>,
    req: RenewStageLeaseRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::RenewStageLease;
    let table_kind = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    let namespace = ctx.plan_params.namespace().clone();
    let timing = ctx.plan_params.timing_policy();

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

    let mut in_flight = match existing {
        StoredStageRow::InFlight(in_flight) => in_flight,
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
                Vec::new(),
            ));
        }
    };

    let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
        namespace,
        key: req.stage_key,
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
            Vec::new(),
        ));
    }

    let observed = ObservedStageLease::from_lease(ObserveStageLeaseParams {
        lease: in_flight.lease.clone(),
        observed_at_unix_millis: ctx.observed_wall_now,
    });
    if let ClassifiedStageLease::Lapsed(lapsed) = LapsedStageLease::classify(observed) {
        emit_setting_event("lease_duration_millis", op, table_kind);
        let lapsed_ctx = LeaseLapsedContext::from_lapsed_lease(LeaseLapsedFromWitnessParams {
            lapsed_lease: LapsedRecordLease::Stage(lapsed),
        });
        return Err(pre_custody_refusal_err(
            op,
            IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(lapsed_ctx)),
            Vec::new(),
        ));
    }

    let renewed_at_unix_millis = ctx
        .observed_wall_now
        .max(req.stage_key.issued_at_unix_millis());
    let active_fencing_token = in_flight.lease.active_fencing_token();
    let new_lease = match timing.grant_stage_lease(StageLeaseGrantParams {
        stage_key: in_flight.lease.namespaced_stage_key().clone(),
        active_fencing_token,
        granted_at_unix_millis: renewed_at_unix_millis,
    }) {
        Ok(lease) => lease,
        Err(err) => {
            return Err(pre_custody_receipt_err(
                OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                },
                Some(err),
                Vec::new(),
            ));
        }
    };
    let lease_expires_at_unix_millis = new_lease.lease_expires_at_unix_millis();
    in_flight.lease = new_lease;
    let updated_row = StoredStageRow::InFlight(in_flight);
    let new_snapshot = write_stage_row_to_snapshot(&snapshot, req.stage_key, &updated_row)
        .map_err(|kind| {
            pre_custody_storage_err(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                kind,
                Vec::new(),
            )
        })?;
    persist_redb_snapshot(ctx.adapter, ctx.call_key, new_snapshot)
        .await
        .map_err(|cause| lift_persist_failure(ctx.adapter, op, Some(table_kind), cause))?;

    Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
        StageLeaseRenewedResponse {
            output_form: ctx.output_form,
            stage_key: req.stage_key,
            active_fencing_token,
            renewed_at_unix_millis,
            lease_expires_at_unix_millis,
        },
    )))
}
