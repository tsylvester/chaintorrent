//! `CheckpointSagaRun` handler for [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::declaration::{
    ClassifiedFencingCheck, ClassifiedSagaLease, FencingCheckFromRecordKeyParams,
    IdempotencyStoreOperationKind, InFlightRecordLease, LapsedRecordLease, LapsedSagaLease,
    NamespacedFencingCheck, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
    NonCurrentFencingWitness, ObserveSagaLeaseParams, ObservedSagaLease, ReclaimedSagaRunParams,
    SagaLeaseGrantParams, SagaRunLifecycleState, SagaRunProgressRecord,
};
use crate::error::{
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreUniversalSlotKind, LeaseLapsedContext,
    LeaseLapsedFromWitnessParams, LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams,
    OperationScopedReceiptSlot, RecordAlreadySettledContext, RecordAlreadySettledFromRecordParams,
    RecordNotFoundContext, RecordNotFoundFromKeyParams, SettledRecordConflictSource,
    SupersededFencingTokenContext, SupersededTokenFromWitnessParams,
};
use crate::port::{
    CheckpointSagaRunRequest, IdempotencyStoreOutput, IdempotencyStorePortReturn,
    SagaCheckpointTransition, SagaRunCheckpointedResponse,
};

use super::intake_and_tracing::{
    emit_setting_event, post_custody_member_err, pre_custody_member_err, pre_custody_receipt_err,
    pre_custody_refusal_err,
};
use super::interface::{IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState};
use super::interface_substitute::StoredSagaRecord;
use super::invoke_stage::InvokeContext;

const fn is_terminal_saga_state(state: SagaRunLifecycleState) -> bool {
    matches!(
        state,
        SagaRunLifecycleState::Completed | SagaRunLifecycleState::CompensatedAborted
    )
}

pub(super) fn handle_checkpoint_saga_run(
    ctx: InvokeContext<'_>,
    req: CheckpointSagaRunRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::CheckpointSagaRun;
    let member_id = ctx.substitute.declaration.identifier();
    let namespace = ctx.plan_params.namespace().clone();
    let observed_now = ctx.state.current_unix_millis;
    let timing = ctx.plan_params.timing_policy();

    match req.transition {
        SagaCheckpointTransition::InitialGrant(progress_record) => {
            let run_key = progress_record.run_key();
            if let Some(existing) = ctx
                .state
                .saga_records
                .get(&namespace)
                .and_then(|ns_map| ns_map.get(&run_key))
            {
                match existing {
                    StoredSagaRecord::Terminal {
                        progress_record: terminal_rec,
                        ..
                    } => {
                        let already_ctx = RecordAlreadySettledContext::from_settled_record(
                            RecordAlreadySettledFromRecordParams {
                                source: SettledRecordConflictSource::SagaRun(terminal_rec.clone()),
                            },
                        );
                        return Err(pre_custody_refusal_err(
                            op,
                            member_id,
                            IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                                already_ctx,
                            )),
                            Vec::new(),
                        ));
                    }
                    StoredSagaRecord::InFlight(in_flight) => {
                        let observed = ObservedSagaLease::from_lease(ObserveSagaLeaseParams {
                            lease: (**in_flight).clone(),
                            observed_at_unix_millis: observed_now,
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
                                    member_id,
                                    IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                                        live_ctx,
                                    )),
                                    Vec::new(),
                                ));
                            }
                            ClassifiedSagaLease::Lapsed(lapsed) => {
                                emit_setting_event("timing_policy.lease_duration_millis", op);
                                let lapsed_ctx = LeaseLapsedContext::from_lapsed_lease(
                                    LeaseLapsedFromWitnessParams {
                                        lapsed_lease: LapsedRecordLease::Saga(Box::new(lapsed)),
                                    },
                                );
                                return Err(pre_custody_refusal_err(
                                    op,
                                    member_id,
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
                    member_id,
                    IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(sup_ctx)),
                    Vec::new(),
                ));
            }

            commit_saga_progress(ctx, namespace, *progress_record, None)
        }
        SagaCheckpointTransition::FencedUpdate(progress_record) => {
            let run_key = progress_record.run_key();
            let Some(existing) = ctx
                .state
                .saga_records
                .get(&namespace)
                .and_then(|ns_map| ns_map.get(&run_key))
            else {
                let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                    namespace,
                    key: run_key,
                });
                let nf_ctx = RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                    record_key,
                });
                return Err(pre_custody_refusal_err(
                    op,
                    member_id,
                    IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
                    Vec::new(),
                ));
            };

            let current_grant = match existing {
                StoredSagaRecord::Terminal {
                    progress_record: terminal_rec,
                    ..
                } => {
                    let already_ctx = RecordAlreadySettledContext::from_settled_record(
                        RecordAlreadySettledFromRecordParams {
                            source: SettledRecordConflictSource::SagaRun(terminal_rec.clone()),
                        },
                    );
                    return Err(pre_custody_refusal_err(
                        op,
                        member_id,
                        IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                            already_ctx,
                        )),
                        Vec::new(),
                    ));
                }
                StoredSagaRecord::InFlight(in_flight) => in_flight.active_fencing_token(),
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
                    member_id,
                    IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(sup_ctx)),
                    Vec::new(),
                ));
            }

            commit_saga_progress(ctx, namespace, *progress_record, None)
        }
        SagaCheckpointTransition::ReclaimLapsed { run_key } => {
            let Some(existing) = ctx
                .state
                .saga_records
                .get(&namespace)
                .and_then(|ns_map| ns_map.get(&run_key))
            else {
                let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
                    namespace,
                    key: run_key,
                });
                let nf_ctx = RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams {
                    record_key,
                });
                return Err(pre_custody_refusal_err(
                    op,
                    member_id,
                    IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
                    Vec::new(),
                ));
            };

            let in_flight = match existing {
                StoredSagaRecord::Terminal {
                    progress_record: terminal_rec,
                    ..
                } => {
                    let already_ctx = RecordAlreadySettledContext::from_settled_record(
                        RecordAlreadySettledFromRecordParams {
                            source: SettledRecordConflictSource::SagaRun(terminal_rec.clone()),
                        },
                    );
                    return Err(pre_custody_refusal_err(
                        op,
                        member_id,
                        IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(
                            already_ctx,
                        )),
                        Vec::new(),
                    ));
                }
                StoredSagaRecord::InFlight(in_flight) => (**in_flight).clone(),
            };

            let observed = ObservedSagaLease::from_lease(ObserveSagaLeaseParams {
                lease: in_flight,
                observed_at_unix_millis: observed_now,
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
                        member_id,
                        IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(live_ctx)),
                        Vec::new(),
                    ));
                }
                ClassifiedSagaLease::Lapsed(lapsed) => lapsed,
            };

            let prior = lapsed.lapsed_fencing_token();
            let Ok(advanced) = prior.advance() else {
                return Err(pre_custody_member_err(
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    op,
                    member_id,
                    IdempotencyStoreSubstituteMemberError::FencingSequenceExhausted {
                        last_issued_token: prior,
                    },
                    Vec::new(),
                ));
            };
            let reclaimed_record =
                SagaRunProgressRecord::from_lapsed_reclamation(ReclaimedSagaRunParams {
                    lapsed_lease: lapsed,
                    reclaimed_fencing_token: advanced,
                });
            emit_setting_event("timing_policy.lease_duration_millis", op);
            let _ = timing;
            commit_saga_progress(ctx, namespace, reclaimed_record, Some(prior))
        }
    }
}

fn commit_saga_progress(
    ctx: InvokeContext<'_>,
    namespace: crate::declaration::IdempotencyNamespace,
    progress_record: SagaRunProgressRecord,
    previous_lapsed_token: Option<FencingToken>,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::CheckpointSagaRun;
    let member_id = ctx.substitute.declaration.identifier();
    let run_key = progress_record.run_key();
    let active_fencing_token = progress_record.fencing_token();
    let timing = ctx.plan_params.timing_policy();
    let observed_now = ctx
        .state
        .current_unix_millis
        .max(run_key.issued_at_unix_millis())
        .max(progress_record.updated_at_unix_millis());

    if is_terminal_saga_state(progress_record.lifecycle_state()) {
        let retention_expires_at_unix_millis =
            match timing.retention_expires_at_unix_millis(observed_now) {
                Ok(deadline) => deadline,
                Err(err) => {
                    return Err(pre_custody_receipt_err(
                        member_id,
                        OperationScopedReceiptSlot::Universal {
                            operation_kind: op,
                            rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                        },
                        Some(err),
                        Vec::new(),
                    ));
                }
            };
        if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
            return Err(post_custody_member_err(
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                op,
                member_id,
                IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                    operation_kind: op,
                },
            ));
        }
        ctx.state.saga_records.entry(namespace).or_default().insert(
            run_key,
            StoredSagaRecord::Terminal {
                progress_record: Box::new(progress_record.clone()),
                retention_expires_at_unix_millis,
            },
        );
        if ctx.state.active_state == IdempotencyStoreSubstituteState::PostSettlementNotificationLost
        {
            return Err(post_custody_member_err(
                IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                op,
                member_id,
                IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
                    operation_kind: op,
                },
            ));
        }
        return Ok(IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
            SagaRunCheckpointedResponse {
                output_form: ctx.output_form,
                progress_record,
                active_fencing_token,
                previous_lapsed_token,
                lease_expires_at_unix_millis: None,
                retention_expires_at_unix_millis: Some(retention_expires_at_unix_millis),
            },
        )));
    }

    let saga_lease = match timing.grant_saga_lease(SagaLeaseGrantParams {
        progress_record: progress_record.clone(),
        active_fencing_token,
        granted_at_unix_millis: observed_now,
    }) {
        Ok(lease) => lease,
        Err(err) => {
            return Err(pre_custody_receipt_err(
                member_id,
                OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                },
                Some(err),
                Vec::new(),
            ));
        }
    };
    let lease_expires_at_unix_millis = saga_lease.lease_expires_at_unix_millis();
    ctx.state
        .saga_records
        .entry(namespace)
        .or_default()
        .insert(run_key, StoredSagaRecord::InFlight(Box::new(saga_lease)));

    if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op },
        ));
    }

    Ok(IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
        SagaRunCheckpointedResponse {
            output_form: ctx.output_form,
            progress_record,
            active_fencing_token,
            previous_lapsed_token,
            lease_expires_at_unix_millis: Some(lease_expires_at_unix_millis),
            retention_expires_at_unix_millis: None,
        },
    )))
}
