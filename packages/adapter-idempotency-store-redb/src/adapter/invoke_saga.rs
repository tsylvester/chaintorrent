//! `CheckpointSagaRun` handler for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyPrimitiveError};
use idempotency_store_port::declaration::{
    ClassifiedFencingCheck, ClassifiedSagaLease, FencingCheckFromRecordKeyParams,
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    InFlightRecordLease, LapsedRecordLease, LapsedSagaLease, NamespacedFencingCheck,
    NamespacedRecordKey, NamespacedRecordKeyPartsParams, NonCurrentFencingWitness,
    ObserveSagaLeaseParams, ObservedSagaLease, ReclaimedSagaRunParams, SagaLeaseGrantParams,
    SagaRunLifecycleState, SagaRunProgressRecord,
};
use idempotency_store_port::error::{
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreUniversalSlotKind, LeaseLapsedContext, LeaseLapsedFromWitnessParams,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams, OperationScopedReceiptSlot,
    RecordAlreadySettledContext, RecordAlreadySettledFromRecordParams, RecordNotFoundContext,
    RecordNotFoundFromKeyParams, SettledRecordConflictSource, SupersededFencingTokenContext,
    SupersededTokenFromWitnessParams,
};
use idempotency_store_port::port::{
    CheckpointSagaRunRequest, IdempotencyStoreOutput, IdempotencyStorePortReturn,
    SagaCheckpointTransition, SagaRunCheckpointedResponse,
};

use super::inner_fs::{ensure_snapshot_loaded, persist_redb_snapshot};
use super::inner_ports::{
    check_call_deadline, emit_setting_event, lift_persist_failure, lift_pre_custody_cause,
    pre_custody_primitive_err, pre_custody_receipt_err, pre_custody_refusal_err,
    pre_custody_storage_err,
};
use super::interface::StoredSagaRow;
use super::invoke_stage::OpRunContext;
use super::storage::{read_saga_row, write_saga_row_to_snapshot};

const fn is_terminal_saga_state(state: SagaRunLifecycleState) -> bool {
    matches!(
        state,
        SagaRunLifecycleState::Completed | SagaRunLifecycleState::CompensatedAborted
    )
}

pub(super) async fn handle_checkpoint_saga_run(
    ctx: OpRunContext<'_>,
    req: CheckpointSagaRunRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::CheckpointSagaRun;
    let table_kind = IdempotencyRecordTableKind::SagaRuns;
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

    match req.transition {
        SagaCheckpointTransition::InitialGrant(progress_record) => {
            let run_key = progress_record.run_key();
            let existing = read_saga_row(&snapshot, &namespace, run_key).map_err(|kind| {
                pre_custody_storage_err(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    kind,
                    Vec::new(),
                )
            })?;
            if let Some(existing_row) = existing {
                match existing_row {
                    StoredSagaRow::Terminal {
                        progress_record: terminal_rec,
                        ..
                    } => {
                        let already_ctx = RecordAlreadySettledContext::from_settled_record(
                            RecordAlreadySettledFromRecordParams {
                                source: SettledRecordConflictSource::SagaRun(terminal_rec),
                            },
                        );
                        return Err(pre_custody_refusal_err(
                            op,
                            IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                                already_ctx,
                            )),
                            Vec::new(),
                        ));
                    }
                    StoredSagaRow::InFlight(in_flight) => {
                        let observed = ObservedSagaLease::from_lease(ObserveSagaLeaseParams {
                            lease: *in_flight,
                            observed_at_unix_millis: ctx.observed_wall_now,
                        });
                        match LapsedSagaLease::classify(observed) {
                            ClassifiedSagaLease::Live(live) => {
                                let live_ctx = LiveLeaseConflictContext::from_in_flight_lease(
                                    LiveLeaseConflictFromLeaseParams {
                                        lease: InFlightRecordLease::Saga(Box::new(live)),
                                    },
                                );
                                return Err(pre_custody_refusal_err(
                                    op,
                                    IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                                        live_ctx,
                                    )),
                                    Vec::new(),
                                ));
                            }
                            ClassifiedSagaLease::Lapsed(lapsed) => {
                                emit_setting_event("lease_duration_millis", op, table_kind);
                                let lapsed_ctx = LeaseLapsedContext::from_lapsed_lease(
                                    LeaseLapsedFromWitnessParams {
                                        lapsed_lease: LapsedRecordLease::Saga(Box::new(lapsed)),
                                    },
                                );
                                return Err(pre_custody_refusal_err(
                                    op,
                                    IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                                        lapsed_ctx,
                                    )),
                                    Vec::new(),
                                ));
                            }
                        }
                    }
                }
            }

            let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                namespace: namespace.clone(),
                key: run_key,
            });
            let fencing_check =
                NamespacedFencingCheck::from_record_key(FencingCheckFromRecordKeyParams {
                    record_key,
                    presented_token: progress_record.fencing_token(),
                    current_grant: FencingToken::initial(),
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
            commit_saga_progress(ctx, &snapshot, namespace, *progress_record, None).await
        }
        SagaCheckpointTransition::FencedUpdate(progress_record) => {
            let run_key = progress_record.run_key();
            let existing = read_saga_row(&snapshot, &namespace, run_key).map_err(|kind| {
                pre_custody_storage_err(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    kind,
                    Vec::new(),
                )
            })?;
            let Some(existing_row) = existing else {
                let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                    namespace,
                    key: run_key,
                });
                let nf_ctx = RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                    record_key,
                });
                return Err(pre_custody_refusal_err(
                    op,
                    IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
                    Vec::new(),
                ));
            };
            let current_grant = match existing_row {
                StoredSagaRow::Terminal {
                    progress_record: terminal_rec,
                    ..
                } => {
                    let already_ctx = RecordAlreadySettledContext::from_settled_record(
                        RecordAlreadySettledFromRecordParams {
                            source: SettledRecordConflictSource::SagaRun(terminal_rec),
                        },
                    );
                    return Err(pre_custody_refusal_err(
                        op,
                        IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                            already_ctx,
                        )),
                        Vec::new(),
                    ));
                }
                StoredSagaRow::InFlight(in_flight) => in_flight.active_fencing_token(),
            };
            let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                namespace: namespace.clone(),
                key: run_key,
            });
            let fencing_check =
                NamespacedFencingCheck::from_record_key(FencingCheckFromRecordKeyParams {
                    record_key,
                    presented_token: progress_record.fencing_token(),
                    current_grant,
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
            commit_saga_progress(ctx, &snapshot, namespace, *progress_record, None).await
        }
        SagaCheckpointTransition::ReclaimLapsed { run_key } => {
            let existing = read_saga_row(&snapshot, &namespace, run_key).map_err(|kind| {
                pre_custody_storage_err(
                    ctx.adapter,
                    op,
                    Some(table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    kind,
                    Vec::new(),
                )
            })?;
            let Some(existing_row) = existing else {
                let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                    namespace,
                    key: run_key,
                });
                let nf_ctx = RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                    record_key,
                });
                return Err(pre_custody_refusal_err(
                    op,
                    IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
                    Vec::new(),
                ));
            };
            let in_flight = match existing_row {
                StoredSagaRow::Terminal {
                    progress_record: terminal_rec,
                    ..
                } => {
                    let already_ctx = RecordAlreadySettledContext::from_settled_record(
                        RecordAlreadySettledFromRecordParams {
                            source: SettledRecordConflictSource::SagaRun(terminal_rec),
                        },
                    );
                    return Err(pre_custody_refusal_err(
                        op,
                        IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                            already_ctx,
                        )),
                        Vec::new(),
                    ));
                }
                StoredSagaRow::InFlight(in_flight) => *in_flight,
            };
            let observed = ObservedSagaLease::from_lease(ObserveSagaLeaseParams {
                lease: in_flight,
                observed_at_unix_millis: ctx.observed_wall_now,
            });
            let lapsed = match LapsedSagaLease::classify(observed) {
                ClassifiedSagaLease::Live(live) => {
                    let live_ctx = LiveLeaseConflictContext::from_in_flight_lease(
                        LiveLeaseConflictFromLeaseParams {
                            lease: InFlightRecordLease::Saga(Box::new(live)),
                        },
                    );
                    return Err(pre_custody_refusal_err(
                        op,
                        IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(live_ctx)),
                        Vec::new(),
                    ));
                }
                ClassifiedSagaLease::Lapsed(lapsed) => lapsed,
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
            let reclaimed =
                SagaRunProgressRecord::from_lapsed_reclamation(ReclaimedSagaRunParams {
                    lapsed_lease: lapsed,
                    reclaimed_fencing_token: advanced,
                });
            emit_setting_event("lease_duration_millis", op, table_kind);
            commit_saga_progress(ctx, &snapshot, namespace, reclaimed, Some(prior)).await
        }
    }
}

async fn commit_saga_progress(
    ctx: OpRunContext<'_>,
    snapshot: &[u8],
    _namespace: IdempotencyNamespace,
    progress_record: SagaRunProgressRecord,
    previous_lapsed_token: Option<FencingToken>,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::CheckpointSagaRun;
    let table_kind = IdempotencyRecordTableKind::SagaRuns;
    let run_key = progress_record.run_key();
    let active_fencing_token = progress_record.fencing_token();
    let timing = ctx.plan_params.timing_policy();
    let observed_now = ctx
        .observed_wall_now
        .max(run_key.issued_at_unix_millis())
        .max(progress_record.updated_at_unix_millis());

    let (row, lease_expires, retention_expires) =
        if is_terminal_saga_state(progress_record.lifecycle_state()) {
            let retention_deadline = match timing.retention_expires_at_unix_millis(observed_now) {
                Ok(d) => d,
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
            (
                StoredSagaRow::Terminal {
                    progress_record: Box::new(progress_record.clone()),
                    retention_expires_at_unix_millis: retention_deadline,
                },
                None,
                Some(retention_deadline),
            )
        } else {
            let lease = match timing.grant_saga_lease(SagaLeaseGrantParams {
                progress_record: progress_record.clone(),
                active_fencing_token,
                granted_at_unix_millis: observed_now,
            }) {
                Ok(l) => l,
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
            let lease_deadline = lease.lease_expires_at_unix_millis();
            (
                StoredSagaRow::InFlight(Box::new(lease)),
                Some(lease_deadline),
                None,
            )
        };

    let new_snapshot = write_saga_row_to_snapshot(snapshot, run_key, &row).map_err(|kind| {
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

    Ok(IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
        SagaRunCheckpointedResponse {
            output_form: ctx.output_form,
            progress_record,
            active_fencing_token,
            previous_lapsed_token,
            lease_expires_at_unix_millis: lease_expires,
            retention_expires_at_unix_millis: retention_expires,
        },
    )))
}
