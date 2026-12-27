//! `AcquireStageLease`, `ResumeStageByKey`, and `SettleStageOutcome` stub handlers supporting [`super::test_harness`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, build_idempotency_outcome_record_form,
    build_input_fingerprint_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, KeyPayloadMismatchContextConstructorParamsOverrides,
    LiveLeaseConflictContextConstructorParamsOverrides, PreCustodyRefusalErrorParams,
    RecordAlreadySettledContextConstructorParamsOverrides, RecoveredSingleUseInputs,
    ReplayedFailureErrorParams, SupersededFencingTokenContextConstructorParamsOverrides,
    build_key_payload_mismatch_context, build_live_lease_conflict_context,
    build_record_already_settled_context, build_superseded_fencing_token_context,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreOutput, ResumeStageByKeyRequest,
    ResumedInFlightStage, SettleStageOutcomeRequest, SettledStageReplay,
    StageLeaseAcquisitionDecision, StageLeaseGrant, StageLeaseOrReplayResponse,
    StageOutcomeSettledResponse, StageResumeDecision, StageResumedOrReplayResponse,
};

use super::test_harness::{
    StoreAcquireBehavior, StoreResumeBehavior, StoreSettleBehavior, build_commit_confirmation,
    build_observed_failure_record, build_settled_output_replay, generic_store_err,
};

pub(super) fn handle_acquire(
    acquire_mode: StoreAcquireBehavior,
    namespace: IdempotencyNamespace,
    lease_ttl: u64,
    retention: u64,
    req: AcquireStageLeaseRequest,
) -> Result<IdempotencyStoreOutput, IdempotencyStoreError> {
    let granted_at = req
        .stage_key
        .issued_at_unix_millis()
        .max(1_740_000_000_000_u64);
    let op = IdempotencyStoreOperationKind::AcquireStageLease;
    match acquire_mode {
        StoreAcquireBehavior::GrantLease => {
            let mut confirmations = Vec::new();
            let mut custody_slots = Vec::new();
            for slot in req.single_use_custody_inputs {
                custody_slots.push(slot.slot_form());
                confirmations.push(build_commit_confirmation(
                    slot.slot_index(),
                    slot.slot_form(),
                ));
            }
            Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                StageLeaseOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageLeaseOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custody_slots,
                        expected_outcome_form: req.expected_outcome_form,
                    },
                    decision: StageLeaseAcquisitionDecision::LeaseGranted(Box::new(
                        StageLeaseGrant {
                            stage_key: req.stage_key,
                            active_fencing_token: FencingToken::initial(),
                            previous_lapsed_token: None,
                            granted_at_unix_millis: granted_at,
                            lease_expires_at_unix_millis: granted_at.saturating_add(lease_ttl),
                            custody_confirmations: confirmations,
                        },
                    )),
                },
            )))
        }
        StoreAcquireBehavior::SettledOutputReplay => {
            let custody_slots: Vec<_> = req
                .single_use_custody_inputs
                .iter()
                .map(|s| s.slot_form())
                .collect();
            let Some(replay) = build_settled_output_replay(
                namespace.clone(),
                req.stage_key,
                req.input_fingerprint.composite_fingerprint(),
                granted_at,
                retention,
            ) else {
                return Err(generic_store_err(op, req.single_use_custody_inputs));
            };
            Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                StageLeaseOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageLeaseOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custody_slots,
                        expected_outcome_form: req.expected_outcome_form,
                    },
                    decision: StageLeaseAcquisitionDecision::SettledReplay(Box::new(replay)),
                },
            )))
        }
        StoreAcquireBehavior::SettledObservedFailureReplay => {
            let custody_slots: Vec<_> = req
                .single_use_custody_inputs
                .iter()
                .map(|s| s.slot_form())
                .collect();
            let Some(obs) = build_observed_failure_record(
                namespace.clone(),
                req.stage_key,
                req.input_fingerprint.composite_fingerprint(),
                granted_at,
            ) else {
                return Err(generic_store_err(op, Vec::new()));
            };
            Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                StageLeaseOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageLeaseOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custody_slots,
                        expected_outcome_form: req.expected_outcome_form,
                    },
                    decision: StageLeaseAcquisitionDecision::SettledReplay(Box::new(
                        SettledStageReplay {
                            outcome_record: obs.into_record(),
                            retention_expires_at_unix_millis: granted_at.saturating_add(retention),
                            output_slot_statuses: Vec::new(),
                        },
                    )),
                },
            )))
        }
        StoreAcquireBehavior::KeyPayloadMismatch => {
            let ctx = build_key_payload_mismatch_context(
                KeyPayloadMismatchContextConstructorParamsOverrides {
                    namespace: Some(namespace),
                    stage_key: Some(req.stage_key),
                    ..Default::default()
                },
            );
            Err(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(ctx)),
                    unconsumed_single_use_slots: req.single_use_custody_inputs,
                },
            ))
        }
        StoreAcquireBehavior::LiveLeaseConflict => {
            let ctx = build_live_lease_conflict_context(
                LiveLeaseConflictContextConstructorParamsOverrides {
                    namespace: Some(namespace),
                    stage_key: Some(req.stage_key),
                    ..Default::default()
                },
            );
            Err(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(ctx)),
                    unconsumed_single_use_slots: req.single_use_custody_inputs,
                },
            ))
        }
        StoreAcquireBehavior::ReplayedFailureError => {
            let Some(obs) = build_observed_failure_record(
                namespace,
                req.stage_key,
                req.input_fingerprint.composite_fingerprint(),
                granted_at,
            ) else {
                return Err(generic_store_err(op, Vec::new()));
            };
            Err(IdempotencyStoreError::from_replayed_failure(
                ReplayedFailureErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    observed_outcome: obs,
                },
            ))
        }
        StoreAcquireBehavior::GenericPreEffectError => {
            Err(generic_store_err(op, req.single_use_custody_inputs))
        }
    }
}

pub(super) fn handle_resume(
    resume_mode: StoreResumeBehavior,
    namespace: IdempotencyNamespace,
    lease_ttl: u64,
    retention: u64,
    req: ResumeStageByKeyRequest,
) -> Result<IdempotencyStoreOutput, IdempotencyStoreError> {
    let granted_at = req
        .stage_key
        .issued_at_unix_millis()
        .max(1_740_000_000_000_u64);
    let expected_outcome_form = req
        .expected_outcome_form
        .unwrap_or_else(|| build_idempotency_outcome_record_form(Default::default()));
    let fp = build_input_fingerprint_record(Default::default());
    let op = IdempotencyStoreOperationKind::ResumeStageByKey;
    match resume_mode {
        StoreResumeBehavior::ReclaimValid | StoreResumeBehavior::ReclaimNonMonotonicToken => {
            let prev = FencingToken::initial();
            let active = match resume_mode {
                StoreResumeBehavior::ReclaimValid => prev.advance().unwrap_or(prev),
                StoreResumeBehavior::ReclaimNonMonotonicToken
                | StoreResumeBehavior::SettledOutputReplay
                | StoreResumeBehavior::SettledObservedFailureReplay
                | StoreResumeBehavior::LiveLeaseConflict
                | StoreResumeBehavior::KeyPayloadMismatch
                | StoreResumeBehavior::ReplayedFailureError => prev,
            };
            Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                StageResumedOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form,
                    },
                    decision: StageResumeDecision::ReclaimedInFlight(Box::new(
                        ResumedInFlightStage {
                            stage_key: req.stage_key,
                            active_fencing_token: active,
                            previous_lapsed_token: prev,
                            granted_at_unix_millis: granted_at,
                            lease_expires_at_unix_millis: granted_at.saturating_add(lease_ttl),
                            recorded_fingerprint: fp,
                            recorded_deduplication: None,
                            in_flight_custody_slots: Vec::new(),
                        },
                    )),
                },
            )))
        }
        StoreResumeBehavior::SettledOutputReplay => {
            let Some(replay) = build_settled_output_replay(
                namespace.clone(),
                req.stage_key,
                fp.composite_fingerprint(),
                granted_at,
                retention,
            ) else {
                return Err(generic_store_err(op, Vec::new()));
            };
            Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                StageResumedOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form,
                    },
                    decision: StageResumeDecision::SettledReplay(Box::new(replay)),
                },
            )))
        }
        StoreResumeBehavior::SettledObservedFailureReplay => {
            let Some(obs) = build_observed_failure_record(
                namespace.clone(),
                req.stage_key,
                fp.composite_fingerprint(),
                granted_at,
            ) else {
                return Err(generic_store_err(op, Vec::new()));
            };
            Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                StageResumedOrReplayResponse {
                    output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                        namespace,
                        scope_kind: req.stage_key.scope_kind(),
                        custodied_input_slots: Vec::new(),
                        expected_outcome_form,
                    },
                    decision: StageResumeDecision::SettledReplay(Box::new(SettledStageReplay {
                        outcome_record: obs.into_record(),
                        retention_expires_at_unix_millis: granted_at.saturating_add(retention),
                        output_slot_statuses: Vec::new(),
                    })),
                },
            )))
        }
        StoreResumeBehavior::LiveLeaseConflict => {
            let ctx = build_live_lease_conflict_context(
                LiveLeaseConflictContextConstructorParamsOverrides {
                    namespace: Some(namespace),
                    stage_key: Some(req.stage_key),
                    ..Default::default()
                },
            );
            Err(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(ctx)),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ))
        }
        StoreResumeBehavior::KeyPayloadMismatch => {
            let ctx = build_key_payload_mismatch_context(
                KeyPayloadMismatchContextConstructorParamsOverrides {
                    namespace: Some(namespace),
                    stage_key: Some(req.stage_key),
                    ..Default::default()
                },
            );
            Err(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(ctx)),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ))
        }
        StoreResumeBehavior::ReplayedFailureError => {
            let Some(obs) = build_observed_failure_record(
                namespace,
                req.stage_key,
                fp.composite_fingerprint(),
                granted_at,
            ) else {
                return Err(generic_store_err(op, Vec::new()));
            };
            Err(IdempotencyStoreError::from_replayed_failure(
                ReplayedFailureErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    observed_outcome: obs,
                },
            ))
        }
    }
}

pub(super) fn handle_settle(
    settle_mode: StoreSettleBehavior,
    namespace: IdempotencyNamespace,
    retention: u64,
    req: SettleStageOutcomeRequest,
) -> Result<IdempotencyStoreOutput, IdempotencyStoreError> {
    let stage_key = req.outcome_record.stage_key();
    let settled_at = req.outcome_record.settled_at_unix_millis();
    let op = IdempotencyStoreOperationKind::SettleStageOutcome;
    match settle_mode {
        StoreSettleBehavior::Succeed => {
            let outcome_kind = req.outcome_record.outcome_kind();
            Ok(IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                StageOutcomeSettledResponse {
                    output_form: IdempotencyStoreOutputForm::StageOutcomeSettled {
                        namespace,
                        scope_kind: stage_key.scope_kind(),
                        record_version: req.outcome_record.record_version(),
                        outcome_form: build_idempotency_outcome_record_form(Default::default()),
                    },
                    stage_key,
                    settled_fencing_token: req.fencing_token,
                    outcome_kind,
                    observed_fact_kind: None,
                    settled_at_unix_millis: settled_at,
                    retention_expires_at_unix_millis: settled_at.saturating_add(retention),
                    output_custody_confirmations: Vec::new(),
                    released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(
                        Vec::new(),
                    ),
                },
            )))
        }
        StoreSettleBehavior::AlreadySettledSameToken => {
            let ctx = build_record_already_settled_context(
                RecordAlreadySettledContextConstructorParamsOverrides {
                    namespace: Some(namespace),
                    stage_key: Some(stage_key),
                    settled_fencing_token: Some(req.fencing_token),
                    settled_at_unix_millis: Some(settled_at),
                    ..Default::default()
                },
            );
            Err(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::RecordAlreadySettled(Box::new(ctx)),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ))
        }
        StoreSettleBehavior::SupersededToken => {
            let ctx = build_superseded_fencing_token_context(
                SupersededFencingTokenContextConstructorParamsOverrides {
                    namespace: Some(namespace),
                    stage_key: Some(stage_key),
                    presented_token: Some(req.fencing_token),
                    ..Default::default()
                },
            );
            Err(IdempotencyStoreError::from_pre_custody_refusal(
                PreCustodyRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: op,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    refusal: IdempotencyStorePreCustodyRefusal::SupersededFencingToken(Box::new(
                        ctx,
                    )),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ))
        }
    }
}
