//! `AcquireStageLease` handler and shared settled-replay helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, SettlementOutcomePayload, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, ClassifiedStageLease, ClassifiedStagePayload,
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, IdempotencyStorePlanParams, InFlightRecordLease, LapsedRecordLease,
    LapsedStageLease, NamespacedStageKey, NamespacedStageKeyConstructorParams,
    ObserveStageLeaseParams, ObservedSettlementOutcomeRecord, ObservedStageLease,
    StageLeaseGrantParams, StagePayloadComparison, StagePayloadFromStageKeyParams,
    StagePayloadMismatchWitness,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchFromWitnessParams, LeaseLapsedContext, LeaseLapsedFromWitnessParams,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams, OperationScopedReceiptSlot,
    RecordAlreadySettledContext, RecordAlreadySettledFromRecordParams, ReplayedFailureErrorParams,
    SettledRecordConflictSource,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreOutput, IdempotencyStorePortReturn,
    SettledStageReplay, StageLeaseAcquisitionDecision, StageLeaseGrant, StageLeaseOrReplayResponse,
};

use super::custody::{CustodyContextSpec, seal_custody_batch};
use super::custody_ops::rollback_sealed_batch_to_slots;
use super::inner_fs::{ensure_snapshot_loaded, persist_redb_snapshot};
use super::inner_ports::{
    cause_admits_pre_custody_recovery, check_call_deadline, emit_setting_event,
    lift_post_custody_cause, lift_pre_custody_cause, post_custody_disposition_for_cause,
    post_custody_storage_err, pre_custody_primitive_err, pre_custody_receipt_err,
    pre_custody_refusal_err, pre_custody_storage_err,
};
use super::interface::{
    AdapterSettledReplayReturn, RedbIdempotencyStoreAdapter, StoredInFlightStageRow,
    StoredSettledStageRow, StoredStageRow,
};
use super::storage::{read_stage_row, write_stage_row_to_snapshot};

/// Execution context passed into each operation handler after intake acceptance and clock sampling.
pub(super) struct OpRunContext<'a> {
    pub(super) adapter: &'a RedbIdempotencyStoreAdapter,
    pub(super) plan_params: &'a IdempotencyStorePlanParams,
    pub(super) output_form: IdempotencyStoreOutputForm,
    pub(super) call_key: StageIdempotencyKey,
    pub(super) started_monotonic: u64,
    pub(super) observed_wall_now: u64,
}

pub(super) fn outcome_record_compatible_with_expected_form(
    outcome_record: &IdempotencyOutcomeRecord,
    expected_form: &IdempotencyOutcomeRecordForm,
) -> bool {
    if outcome_record.matches_form(expected_form) {
        return true;
    }
    if outcome_record.record_version() < expected_form.minimum_record_version() {
        return false;
    }
    match (
        outcome_record.envelope().payload(),
        expected_form.arm_form(),
    ) {
        (
            SettlementOutcomePayload::ObservedSettlement(_),
            IdempotencyOutcomeArmForm::OutputProducts { .. },
        ) => true,
        (
            SettlementOutcomePayload::OutputProducts { .. },
            IdempotencyOutcomeArmForm::OutputProducts { .. }
            | IdempotencyOutcomeArmForm::ObservedSettlement { .. },
        )
        | (
            SettlementOutcomePayload::ObservedSettlement(_),
            IdempotencyOutcomeArmForm::ObservedSettlement { .. },
        ) => false,
    }
}

pub(super) fn replay_settled_stage(
    settled: &StoredSettledStageRow,
    operation_kind: IdempotencyStoreOperationKind,
) -> AdapterSettledReplayReturn {
    match ObservedSettlementOutcomeRecord::classify(settled.outcome_record.clone()) {
        ClassifiedOutcomeRecord::OutputProducts(outcome_record) => Ok(SettledStageReplay {
            outcome_record: *outcome_record,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
            output_slot_statuses: settled.output_slot_statuses.clone(),
        }),
        ClassifiedOutcomeRecord::ObservedSettlement(observed) => Err(
            IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                observed_outcome: *observed,
            }),
        ),
    }
}

pub(super) async fn handle_acquire_stage_lease(
    ctx: OpRunContext<'_>,
    req: AcquireStageLeaseRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::AcquireStageLease;
    let table_kind = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
    let namespace = ctx.plan_params.namespace().clone();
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
                req.single_use_custody_inputs,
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
            req.single_use_custody_inputs,
        ));
    }

    let existing_opt = match read_stage_row(&snapshot, &namespace, req.stage_key) {
        Ok(opt) => opt,
        Err(kind) => {
            return Err(pre_custody_storage_err(
                ctx.adapter,
                op,
                Some(table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                kind,
                req.single_use_custody_inputs,
            ));
        }
    };

    let mut previous_lapsed_token: Option<FencingToken> = None;
    let mut next_token = FencingToken::initial();

    if let Some(existing) = existing_opt {
        let (recorded_fp, recorded_dedup, existing_stage_key) = match &existing {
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
            stage_key: existing_stage_key,
            recorded_fingerprint: recorded_fp,
            presented_fingerprint: req.input_fingerprint.composite_fingerprint(),
            recorded_deduplication: recorded_dedup,
            presented_deduplication: req.deduplication_identity.clone(),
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
                req.single_use_custody_inputs,
            ));
        }

        match existing {
            StoredStageRow::Settled(settled) => {
                if !req.single_use_custody_inputs.is_empty() {
                    let already_ctx = RecordAlreadySettledContext::from_settled_record(
                        RecordAlreadySettledFromRecordParams {
                            source: SettledRecordConflictSource::StageOutcome(Box::new(
                                settled.outcome_record.clone(),
                            )),
                        },
                    );
                    return Err(pre_custody_refusal_err(
                        op,
                        IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                            already_ctx,
                        )),
                        req.single_use_custody_inputs,
                    ));
                }
                if !outcome_record_compatible_with_expected_form(
                    &settled.outcome_record,
                    &req.expected_outcome_form,
                ) {
                    return Err(pre_custody_receipt_err(
                        OperationScopedReceiptSlot::StageTable {
                            stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                            rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                        },
                        None,
                        Vec::new(),
                    ));
                }
                let replay = replay_settled_stage(&settled, op)?;
                return Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                    StageLeaseOrReplayResponse {
                        output_form: ctx.output_form,
                        decision: StageLeaseAcquisitionDecision::SettledReplay(Box::new(replay)),
                    },
                )));
            }
            StoredStageRow::InFlight(in_flight) => {
                let observed = ObservedStageLease::from_lease(ObserveStageLeaseParams {
                    lease: in_flight.lease.clone(),
                    observed_at_unix_millis: ctx.observed_wall_now,
                });
                match LapsedStageLease::classify(observed) {
                    ClassifiedStageLease::Live(live) => {
                        let live_ctx = LiveLeaseConflictContext::from_in_flight_lease(
                            LiveLeaseConflictFromLeaseParams {
                                lease: InFlightRecordLease::Stage(live),
                            },
                        );
                        return Err(pre_custody_refusal_err(
                            op,
                            IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                                live_ctx,
                            )),
                            req.single_use_custody_inputs,
                        ));
                    }
                    ClassifiedStageLease::Lapsed(lapsed) => {
                        emit_setting_event("lease_duration_millis", op, table_kind);
                        if !in_flight.custody_slots.is_empty()
                            || !req.single_use_custody_inputs.is_empty()
                        {
                            let lapsed_ctx = LeaseLapsedContext::from_lapsed_lease(
                                LeaseLapsedFromWitnessParams {
                                    lapsed_lease: LapsedRecordLease::Stage(lapsed),
                                },
                            );
                            return Err(pre_custody_refusal_err(
                                op,
                                IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                                    lapsed_ctx,
                                )),
                                req.single_use_custody_inputs,
                            ));
                        }
                        let prior = lapsed.lapsed_fencing_token();
                        let Ok(advanced) = prior.advance() else {
                            return Err(pre_custody_primitive_err(
                                ctx.adapter,
                                op,
                                Some(table_kind),
                                IdempotencyPrimitiveError::FencingTokenOverflow,
                                req.single_use_custody_inputs,
                            ));
                        };
                        previous_lapsed_token = Some(prior);
                        next_token = advanced;
                    }
                }
            }
        }
    }

    let granted_at_unix_millis = ctx
        .observed_wall_now
        .max(req.stage_key.issued_at_unix_millis());
    let namespaced_stage_key =
        match NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
            namespace,
            stage_key: req.stage_key,
        }) {
            Ok(key) => key,
            Err(err) => {
                return Err(pre_custody_receipt_err(
                    OperationScopedReceiptSlot::Universal {
                        operation_kind: op,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                    },
                    Some(err),
                    req.single_use_custody_inputs,
                ));
            }
        };
    let lease = match timing.grant_stage_lease(StageLeaseGrantParams {
        stage_key: namespaced_stage_key,
        active_fencing_token: next_token,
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
                req.single_use_custody_inputs,
            ));
        }
    };

    let custody_ctx = CustodyContextSpec::InFlight {
        stage_key: req.stage_key,
        fencing_token: next_token,
        input_fingerprint: req.input_fingerprint.composite_fingerprint(),
    };
    let sealed = seal_custody_batch(
        ctx.adapter,
        ctx.call_key,
        ctx.observed_wall_now,
        op,
        custody_ctx,
        req.single_use_custody_inputs,
    )
    .await?;

    let lease_expires_at_unix_millis = lease.lease_expires_at_unix_millis();
    let row = StoredStageRow::InFlight(Box::new(StoredInFlightStageRow {
        lease,
        input_fingerprint: req.input_fingerprint,
        deduplication_identity: req.deduplication_identity,
        expected_outcome_form: req.expected_outcome_form,
        custody_slots: sealed.stored_slots.clone(),
    }));

    let new_snapshot = match write_stage_row_to_snapshot(&snapshot, req.stage_key, &row) {
        Ok(bytes) => bytes,
        Err(kind) => {
            let recovered = rollback_sealed_batch_to_slots(
                ctx.adapter,
                ctx.call_key,
                ctx.observed_wall_now,
                custody_ctx,
                sealed.stored_slots,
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
            custody_ctx,
            sealed.stored_slots,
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
            custody_ctx,
            sealed.stored_slots,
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

    Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
        StageLeaseOrReplayResponse {
            output_form: ctx.output_form,
            decision: StageLeaseAcquisitionDecision::LeaseGranted(Box::new(StageLeaseGrant {
                stage_key: req.stage_key,
                active_fencing_token: next_token,
                previous_lapsed_token,
                granted_at_unix_millis,
                lease_expires_at_unix_millis,
                custody_confirmations: sealed.confirmations,
            })),
        },
    )))
}
