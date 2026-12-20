//! `ResumeStageByKey` and `RenewStageLease` handlers for [`super::IdempotencyStorePortSubstitute`].

use crate::declaration::{
    ClassifiedFencingCheck, ClassifiedStageLease, ClassifiedStagePayload,
    FencingCheckFromRecordKeyParams, IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind,
    InFlightRecordLease, LapsedRecordLease, LapsedStageLease, NamespacedFencingCheck,
    NamespacedRecordKey, NamespacedRecordKeyPartsParams, NonCurrentFencingWitness,
    ObserveStageLeaseParams, ObservedStageLease, SingleUseCustodySlotForm, StageLeaseGrantParams,
    StagePayloadComparison, StagePayloadFromStageKeyParams, StagePayloadMismatchWitness,
};
use crate::error::{
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreStageOperationKind,
    IdempotencyStoreStageSlotKind, IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchFromWitnessParams, LeaseLapsedContext, LeaseLapsedFromWitnessParams,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams, OperationScopedReceiptSlot,
    RecordAlreadySettledContext, RecordAlreadySettledFromRecordParams, RecordNotFoundContext,
    RecordNotFoundFromKeyParams, SettledRecordConflictSource, SupersededFencingTokenContext,
    SupersededTokenFromWitnessParams,
};
use crate::port::{
    IdempotencyStoreOutput, IdempotencyStorePortReturn, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, ResumedInFlightStage, StageLeaseRenewedResponse, StageResumeDecision,
    StageResumedOrReplayResponse,
};

use super::custody_codec::reconstruct_custody_slot;
use super::intake_and_tracing::{
    emit_setting_event, post_custody_member_err, pre_custody_member_err, pre_custody_receipt_err,
    pre_custody_refusal_err,
};
use super::interface::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
    UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
};
use super::interface_substitute::StoredStageRecord;
use super::invoke_stage::{
    InvokeContext, outcome_record_compatible_with_expected_form, replay_settled_stage,
};

pub(super) fn handle_resume_stage_by_key(
    ctx: InvokeContext<'_>,
    req: ResumeStageByKeyRequest,
    expected_custody_forms: &[SingleUseCustodySlotForm],
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::ResumeStageByKey;
    let member_id = ctx.substitute.declaration.identifier();
    let namespace = ctx.plan_params.namespace().clone();
    let observed_now = ctx.state.current_unix_millis;
    let timing = ctx.plan_params.timing_policy();

    if ctx.state.active_state == IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion {
        return Err(pre_custody_member_err(
            IdempotencyStorePreCustodyDisposition::ValueRefusal,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::UnreadableRetainedRecordVersion {
                unsupported_version_tag: UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
            },
            Vec::new(),
        ));
    }

    let Some(existing) = ctx
        .state
        .stage_records
        .get_mut(&namespace)
        .and_then(|ns_map| ns_map.get_mut(&req.stage_key))
    else {
        let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
            namespace,
            key: req.stage_key,
        });
        let nf_ctx =
            RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams { record_key });
        return Err(pre_custody_refusal_err(
            op,
            member_id,
            IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
            Vec::new(),
        ));
    };

    if let Some(expected_fp) = req.expected_fingerprint {
        let (recorded_fp, recorded_dedup, ns_stage_key) = match existing {
            StoredStageRecord::InFlight(in_flight) => (
                in_flight.input_fingerprint.composite_fingerprint(),
                in_flight.deduplication_identity.clone(),
                in_flight.lease.namespaced_stage_key().clone(),
            ),
            StoredStageRecord::Settled(settled) => (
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
                member_id,
                IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(mismatch_ctx)),
                Vec::new(),
            ));
        }
    }

    match existing {
        StoredStageRecord::Settled(settled) => {
            if !outcome_record_compatible_with_expected_form(
                &settled.outcome_record,
                expected_outcome_form,
            ) {
                return Err(pre_custody_receipt_err(
                    member_id,
                    OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
                        rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    None,
                    Vec::new(),
                ));
            }
            let replay = replay_settled_stage(settled, op, member_id)?;
            Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                StageResumedOrReplayResponse {
                    output_form: ctx.output_form,
                    decision: StageResumeDecision::SettledReplay(Box::new(replay)),
                },
            )))
        }
        StoredStageRecord::InFlight(in_flight) => {
            if &in_flight.expected_outcome_form != expected_outcome_form {
                return Err(pre_custody_receipt_err(
                    member_id,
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
                    member_id,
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
                observed_at_unix_millis: observed_now,
            });
            match LapsedStageLease::classify(observed) {
                ClassifiedStageLease::Live(live) => {
                    let live_ctx = LiveLeaseConflictContext::from_in_flight_lease(
                        LiveLeaseConflictFromLeaseParams {
                            lease: InFlightRecordLease::Stage(live),
                        },
                    );
                    Err(pre_custody_refusal_err(
                        op,
                        member_id,
                        IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(live_ctx)),
                        Vec::new(),
                    ))
                }
                ClassifiedStageLease::Lapsed(lapsed) => {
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
                    let granted_at_unix_millis =
                        observed_now.max(req.stage_key.issued_at_unix_millis());
                    let new_lease = match timing.grant_stage_lease(StageLeaseGrantParams {
                        stage_key: in_flight.lease.namespaced_stage_key().clone(),
                        active_fencing_token: advanced,
                        granted_at_unix_millis,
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
                    let mut reconstructed = Vec::with_capacity(in_flight.custody_slots.len());
                    for persisted in &in_flight.custody_slots {
                        match reconstruct_custody_slot(&ctx.substitute.wrapping_key, persisted) {
                            Ok(slot) => reconstructed.push(slot),
                            Err(member_error) => {
                                return Err(post_custody_member_err(
                                    IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                                    op,
                                    member_id,
                                    member_error,
                                ));
                            }
                        }
                    }
                    let lease_expires_at_unix_millis = new_lease.lease_expires_at_unix_millis();
                    in_flight.lease = new_lease;
                    emit_setting_event("timing_policy.lease_duration_millis", op);

                    if ctx.state.active_state
                        == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit
                    {
                        return Err(post_custody_member_err(
                            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                            op,
                            member_id,
                            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted {
                                operation_kind: op,
                            },
                        ));
                    }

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
                                    recorded_fingerprint: in_flight.input_fingerprint.clone(),
                                    recorded_deduplication: in_flight
                                        .deduplication_identity
                                        .clone(),
                                    in_flight_custody_slots: reconstructed,
                                },
                            )),
                        },
                    )))
                }
            }
        }
    }
}

pub(super) fn handle_renew_stage_lease(
    ctx: InvokeContext<'_>,
    req: RenewStageLeaseRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::RenewStageLease;
    let member_id = ctx.substitute.declaration.identifier();
    let namespace = ctx.plan_params.namespace().clone();
    let observed_now = ctx.state.current_unix_millis;
    let timing = ctx.plan_params.timing_policy();

    let Some(existing) = ctx
        .state
        .stage_records
        .get_mut(&namespace)
        .and_then(|ns_map| ns_map.get_mut(&req.stage_key))
    else {
        let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
            namespace,
            key: req.stage_key,
        });
        let nf_ctx =
            RecordNotFoundContext::from_record_key(RecordNotFoundFromKeyParams { record_key });
        return Err(pre_custody_refusal_err(
            op,
            member_id,
            IdempotencyStorePreCustodyRefusal::RecordNotFound(Box::new(nf_ctx)),
            Vec::new(),
        ));
    };

    let in_flight = match existing {
        StoredStageRecord::InFlight(in_flight) => in_flight,
        StoredStageRecord::Settled(settled) => {
            let already_ctx = RecordAlreadySettledContext::from_settled_record(
                RecordAlreadySettledFromRecordParams {
                    source: SettledRecordConflictSource::StageOutcome(Box::new(
                        settled.outcome_record.clone(),
                    )),
                },
            );
            return Err(pre_custody_refusal_err(
                op,
                member_id,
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
            member_id,
            IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(sup_ctx)),
            Vec::new(),
        ));
    }

    let observed = ObservedStageLease::from_lease(ObserveStageLeaseParams {
        lease: in_flight.lease.clone(),
        observed_at_unix_millis: observed_now,
    });
    if let ClassifiedStageLease::Lapsed(lapsed) = LapsedStageLease::classify(observed) {
        emit_setting_event("timing_policy.lease_duration_millis", op);
        let lapsed_ctx = LeaseLapsedContext::from_lapsed_lease(LeaseLapsedFromWitnessParams {
            lapsed_lease: LapsedRecordLease::Stage(lapsed),
        });
        return Err(pre_custody_refusal_err(
            op,
            member_id,
            IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(lapsed_ctx)),
            Vec::new(),
        ));
    }

    let renewed_at_unix_millis = observed_now.max(req.stage_key.issued_at_unix_millis());
    let active_fencing_token = in_flight.lease.active_fencing_token();
    let new_lease = match timing.grant_stage_lease(StageLeaseGrantParams {
        stage_key: in_flight.lease.namespaced_stage_key().clone(),
        active_fencing_token,
        granted_at_unix_millis: renewed_at_unix_millis,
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
    let lease_expires_at_unix_millis = new_lease.lease_expires_at_unix_millis();
    in_flight.lease = new_lease;

    if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op },
        ));
    }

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
