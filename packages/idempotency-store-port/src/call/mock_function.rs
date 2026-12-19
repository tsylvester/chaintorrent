//! Production-typed [`mock_call_idempotency_store`] function mock aligned across all eight store operations for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, ObservedSettlementFactKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyStoreInputForm, IdempotencyStoreOutputForm,
    MAX_SAGA_STAGE_PROGRESS_ENTRIES, SagaRunProgressRecordOverrides,
    SagaStageProgressEntryOverrides, SingleUseCustodySlotOverrides, build_saga_run_progress_record,
    build_saga_stage_progress_entry, build_single_use_custody_slot,
};
use crate::error::RecoveredSingleUseInputs;
use crate::port::{
    CustodyCommitConfirmationOverrides, ExpiredRecordsPurgedResponseOverrides,
    IdempotencyStoreInput, IdempotencyStoreOutput, LapsedRecordsListedResponseOverrides,
    ResumedInFlightStageOverrides, SagaCheckpointTransition, SagaRunCheckpointedResponseOverrides,
    SingleUseOutputsClaimedResponseOverrides, StageLeaseAcquisitionDecision,
    StageLeaseGrantOverrides, StageLeaseOrReplayResponseOverrides,
    StageLeaseRenewedResponseOverrides, StageOutcomeSettledResponseOverrides, StageResumeDecision,
    StageResumedOrReplayResponseOverrides, build_custody_commit_confirmation,
    build_expired_records_purged_response, build_lapsed_records_listed_response,
    build_resumed_in_flight_stage, build_saga_run_checkpointed_response,
    build_single_use_outputs_claimed_response, build_stage_lease_grant,
    build_stage_lease_or_replay_response, build_stage_lease_renewed_response,
    build_stage_outcome_settled_response, build_stage_resumed_or_replay_response,
};

use super::interface::{
    CallIdempotencyStoreFn, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreFamilyCallFuture,
};

fn stage_key_for_mock(
    scope_kind: IdempotencyScopeKind,
    candidate: Option<boundary_wrappers::idempotency_primitives::StageIdempotencyKey>,
) -> boundary_wrappers::idempotency_primitives::StageIdempotencyKey {
    candidate
        .filter(|k| k.scope_kind() == scope_kind)
        .unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope_kind),
                ..Default::default()
            })
        })
}

fn aligned_mock_output(
    params: &IdempotencyStoreCallParams,
    payload: &IdempotencyStoreCallPayload,
) -> IdempotencyStoreOutput {
    let namespace = params.plan_params.namespace().clone();
    match &payload.store_payload.input_form {
        IdempotencyStoreInputForm::AcquireStageLease {
            scope_kind,
            custody_slots,
            expected_outcome_form,
            ..
        } => {
            let candidate = match &payload.store_payload.input {
                IdempotencyStoreInput::AcquireStageLease(req) => Some(req.stage_key),
                IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
            };
            let stage_key = stage_key_for_mock(*scope_kind, candidate);
            let custody_confirmations = custody_slots
                .iter()
                .enumerate()
                .map(|(idx, slot_form)| {
                    build_custody_commit_confirmation(CustodyCommitConfirmationOverrides {
                        slot_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                        slot_form: Some(*slot_form),
                        ..Default::default()
                    })
                })
                .collect();
            let grant = build_stage_lease_grant(StageLeaseGrantOverrides {
                stage_key: Some(stage_key),
                custody_confirmations: Some(custody_confirmations),
                ..Default::default()
            });
            let output_form = IdempotencyStoreOutputForm::StageLeaseOrReplay {
                namespace,
                scope_kind: *scope_kind,
                custody_slots: custody_slots.clone(),
                expected_outcome_form: expected_outcome_form.clone(),
            };
            IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                build_stage_lease_or_replay_response(StageLeaseOrReplayResponseOverrides {
                    output_form: Some(output_form),
                    decision: Some(StageLeaseAcquisitionDecision::LeaseGranted(Box::new(grant))),
                }),
            ))
        }
        IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind,
            custodied_input_slots,
            expected_outcome_form,
        } => {
            let candidate = match &payload.store_payload.input {
                IdempotencyStoreInput::ResumeStageByKey(req) => Some(req.stage_key),
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
            };
            let stage_key = stage_key_for_mock(*scope_kind, candidate);
            let in_flight_custody_slots = custodied_input_slots
                .iter()
                .enumerate()
                .map(|(idx, slot_form)| {
                    build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                        slot_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                        slot_form: Some(*slot_form),
                        value: None,
                    })
                })
                .collect();
            let resumed = build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(stage_key),
                in_flight_custody_slots: Some(in_flight_custody_slots),
                ..Default::default()
            });
            let output_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace,
                scope_kind: *scope_kind,
                custodied_input_slots: custodied_input_slots.clone(),
                expected_outcome_form: expected_outcome_form.clone(),
            };
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                    output_form: Some(output_form),
                    decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(resumed))),
                }),
            ))
        }
        IdempotencyStoreInputForm::RenewStageLease { scope_kind } => {
            let candidate = match &payload.store_payload.input {
                IdempotencyStoreInput::RenewStageLease(req) => Some(req.stage_key),
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
            };
            let stage_key = stage_key_for_mock(*scope_kind, candidate);
            let output_form = IdempotencyStoreOutputForm::StageLeaseRenewed {
                namespace,
                scope_kind: *scope_kind,
            };
            IdempotencyStoreOutput::StageLeaseRenewed(Box::new(build_stage_lease_renewed_response(
                StageLeaseRenewedResponseOverrides {
                    output_form: Some(output_form),
                    stage_key: Some(stage_key),
                    ..Default::default()
                },
            )))
        }
        IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind,
            record_version,
            outcome_form,
            observed_fact_kind,
        } => {
            let candidate = match &payload.store_payload.input {
                IdempotencyStoreInput::SettleStageOutcome(req) => {
                    Some(req.outcome_record.stage_key())
                }
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
            };
            let stage_key = stage_key_for_mock(*scope_kind, candidate);
            let (outcome_kind, fact_kind, confirmations) = match outcome_form.arm_form() {
                IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
                    let confirmations = output_slots
                        .iter()
                        .filter_map(|decl| {
                            decl.single_use_custody_form().map(|slot_form| {
                                build_custody_commit_confirmation(
                                    CustodyCommitConfirmationOverrides {
                                        slot_index: Some(decl.slot_index()),
                                        slot_form: Some(slot_form),
                                        ..Default::default()
                                    },
                                )
                            })
                        })
                        .collect();
                    (SettlementOutcomeKind::OutputProducts, None, confirmations)
                }
                IdempotencyOutcomeArmForm::ObservedSettlement { allowed_fact_kind } => {
                    let chosen_fact = observed_fact_kind
                        .or(*allowed_fact_kind)
                        .unwrap_or(ObservedSettlementFactKind::NoEffectObserved);
                    (
                        SettlementOutcomeKind::ObservedServiceSettlement,
                        Some(chosen_fact),
                        Vec::new(),
                    )
                }
            };
            let output_form = IdempotencyStoreOutputForm::StageOutcomeSettled {
                namespace,
                scope_kind: *scope_kind,
                record_version: *record_version,
                outcome_form: outcome_form.clone(),
            };
            IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
                    output_form: Some(output_form),
                    stage_key: Some(stage_key),
                    outcome_kind: Some(outcome_kind),
                    observed_fact_kind: Some(fact_kind),
                    output_custody_confirmations: Some(confirmations),
                    ..Default::default()
                }),
            ))
        }
        IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            scope_kind,
            claimed_output_slots,
        } => {
            let candidate = match &payload.store_payload.input {
                IdempotencyStoreInput::ClaimSingleUseOutputs(req) => Some(req.stage_key),
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
            };
            let stage_key = stage_key_for_mock(*scope_kind, candidate);
            let slots = claimed_output_slots
                .iter()
                .enumerate()
                .map(|(idx, slot_form)| {
                    build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                        slot_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                        slot_form: Some(*slot_form),
                        value: None,
                    })
                })
                .collect();
            let claimed_outputs = RecoveredSingleUseInputs::from_custody_slots(slots);
            let output_form = IdempotencyStoreOutputForm::SingleUseOutputsClaimed {
                namespace,
                scope_kind: *scope_kind,
                claimed_output_slots: claimed_output_slots.clone(),
            };
            IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
                build_single_use_outputs_claimed_response(
                    SingleUseOutputsClaimedResponseOverrides {
                        output_form: Some(output_form),
                        stage_key: Some(stage_key),
                        claimed_outputs: Some(claimed_outputs),
                        ..Default::default()
                    },
                ),
            ))
        }
        IdempotencyStoreInputForm::CheckpointSagaRun {
            scope_kind,
            record_version,
            compensable_stage_count,
        } => {
            let matching_record = match &payload.store_payload.input {
                IdempotencyStoreInput::CheckpointSagaRun(req) => match &req.transition {
                    SagaCheckpointTransition::InitialGrant(rec)
                    | SagaCheckpointTransition::FencedUpdate(rec)
                        if rec.namespace() == &namespace
                            && rec.record_version() == *record_version
                            && rec.compensable_stages().len()
                                == usize::from(*compensable_stage_count) =>
                    {
                        Some(rec.as_ref().clone())
                    }
                    SagaCheckpointTransition::InitialGrant(_)
                    | SagaCheckpointTransition::FencedUpdate(_)
                    | SagaCheckpointTransition::ReclaimLapsed { .. } => None,
                },
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_) => None,
            };
            let progress_record = matching_record.unwrap_or_else(|| {
                let run_key =
                    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaRun),
                        correlation_id: Some([0x21_u8; CORRELATION_ID_BYTE_LENGTH]),
                        stage_identity_digest: Some([0x43_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                        issued_at_unix_millis: None,
                    });
                let bounded_count =
                    usize::from(*compensable_stage_count).min(MAX_SAGA_STAGE_PROGRESS_ENTRIES);
                let compensable_stages = (0..bounded_count)
                    .map(|idx| {
                        let fill_byte = u8::try_from(idx.saturating_add(1)).unwrap_or(1_u8);
                        let stage_key = build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides {
                                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                                correlation_id: Some(*run_key.correlation_id()),
                                stage_identity_digest: Some(
                                    [fill_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                                ),
                                issued_at_unix_millis: Some(run_key.issued_at_unix_millis()),
                            },
                        );
                        build_saga_stage_progress_entry(SagaStageProgressEntryOverrides {
                            topological_index: Some(u16::try_from(idx).unwrap_or(u16::MAX)),
                            stage_key: Some(stage_key),
                            ..Default::default()
                        })
                    })
                    .collect();
                build_saga_run_progress_record(SagaRunProgressRecordOverrides {
                    record_version: Some(*record_version),
                    namespace: Some(namespace.clone()),
                    run_key: Some(run_key),
                    compensable_stages: Some(compensable_stages),
                    ..Default::default()
                })
            });
            let output_form = IdempotencyStoreOutputForm::SagaRunCheckpointed {
                namespace,
                scope_kind: *scope_kind,
                record_version: *record_version,
                compensable_stage_count: *compensable_stage_count,
            };
            IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
                build_saga_run_checkpointed_response(SagaRunCheckpointedResponseOverrides {
                    output_form: Some(output_form),
                    progress_record: Some(progress_record),
                    ..Default::default()
                }),
            ))
        }
        IdempotencyStoreInputForm::ListLapsedRecords {
            table_kind,
            max_records,
        } => {
            let output_form = IdempotencyStoreOutputForm::LapsedRecordsListed {
                namespace,
                table_kind: *table_kind,
                max_records: *max_records,
            };
            IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                build_lapsed_records_listed_response(LapsedRecordsListedResponseOverrides {
                    output_form: Some(output_form),
                    table_kind: Some(*table_kind),
                    entries: Some(Vec::new()),
                    next_cursor: Some(None),
                    ..Default::default()
                }),
            ))
        }
        IdempotencyStoreInputForm::PurgeExpiredRecords {
            table_kind,
            max_records,
        } => {
            let output_form = IdempotencyStoreOutputForm::ExpiredRecordsPurged {
                namespace,
                table_kind: *table_kind,
                max_records: *max_records,
            };
            IdempotencyStoreOutput::ExpiredRecordsPurged(build_expired_records_purged_response(
                ExpiredRecordsPurgedResponseOverrides {
                    output_form: Some(output_form),
                    table_kind: Some(*table_kind),
                    purged_record_count: Some(0_u16),
                    erased_encrypted_slot_count: Some(0_u32),
                    has_more_expired: Some(false),
                    ..Default::default()
                },
            ))
        }
    }
}

/// Production-typed function mock implementing [`CallIdempotencyStoreFn`] with zero extra parameters and zero call-recording state.
pub fn mock_call_idempotency_store<'a>(
    _deps: &'a IdempotencyStoreCallDeps,
    params: IdempotencyStoreCallParams,
    payload: IdempotencyStoreCallPayload,
) -> IdempotencyStoreFamilyCallFuture<'a> {
    let output = aligned_mock_output(&params, &payload);
    Box::pin(std::future::ready(Ok(output)))
}

const _: CallIdempotencyStoreFn = mock_call_idempotency_store;
