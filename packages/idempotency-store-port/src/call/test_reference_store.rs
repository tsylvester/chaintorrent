//! Self-contained in-memory reference [`IIdempotencyStorePort`] and [`IIdempotencyStoreContractSubjectFactory`] used to verify producer and consumer contract runners in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedSettlementFactKind, SettlementOutcomeKind, SettlementOutcomePayload,
};

use crate::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayloadOverrides, accept_idempotency_store_forms,
    build_idempotency_store_acceptance_payload,
};
use crate::declaration::{
    ClassifiedOutcomeRecord, ClassifiedStagePayload, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, ObservedSettlementOutcomeRecord, SagaRunLifecycleState,
    ServiceDeduplicationIdentity, StagePayloadComparison, StagePayloadComparisonConstructorParams,
    StagePayloadMismatchWitness, build_idempotency_store_declaration,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreStageOperationKind,
    IdempotencyStoreStageSlotKind, IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchFromWitnessParams, OperationScopedReceiptSlot, PreCustodyRefusalErrorParams,
    RecoveredSingleUseInputs, ReplayedFailureErrorParams,
};
use crate::port::{
    ExpiredRecordsPurgedResponse, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, LapsedRecordsListedResponse, SagaCheckpointTransition,
    SagaRunCheckpointedResponse, SingleUseOutputsClaimedResponse, StageLeaseAcquisitionDecision,
    StageLeaseGrant, StageLeaseOrReplayResponse, StageLeaseRenewedResponse,
    StageOutcomeSettledResponse, StageResumeDecision, StageResumedOrReplayResponse,
};

use super::interface::{
    IIdempotencyStoreContractSubjectFactory, IdempotencyStoreRegisteredMember,
    PrepareRegisteredMemberParams, PrepareRegisteredMemberPayload, PrepareRegisteredMemberReturn,
};
use super::test_reference_store_helpers::{
    ReferenceStoreState, StoredSagaEntry, StoredStageEntry, build_replay_payload,
    dedup_valid_for_receipt, extract_input_slots, make_confirmation, receipt_err,
    slot_valid_for_receipt,
};

pub(super) struct InMemoryReferencePort {
    declaration: crate::declaration::IdempotencyStoreDeclaration,
    state: Mutex<ReferenceStoreState>,
}

impl InMemoryReferencePort {
    pub(super) fn new() -> Self {
        Self {
            declaration: build_idempotency_store_declaration(Default::default()),
            state: Mutex::new(ReferenceStoreState::default()),
        }
    }
}

pub(super) struct ReferenceSubjectFactory;

impl IIdempotencyStoreContractSubjectFactory for ReferenceSubjectFactory {
    fn prepare_registered_member(
        &self,
        _params: PrepareRegisteredMemberParams,
        _payload: PrepareRegisteredMemberPayload,
    ) -> PrepareRegisteredMemberReturn {
        let port = InMemoryReferencePort::new();
        let declaration = port.declaration.clone();
        Ok(IdempotencyStoreRegisteredMember {
            declaration,
            port: Arc::new(port),
        })
    }
}

impl IIdempotencyStorePort for InMemoryReferencePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let result = self.invoke_sync(params, payload);
        Box::pin(std::future::ready(result))
    }
}

impl InMemoryReferencePort {
    fn invoke_sync(
        &self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> crate::port::IdempotencyStorePortReturn {
        let op_kind = payload.input_form.operation_kind();
        let acceptance_payload = build_idempotency_store_acceptance_payload(
            IdempotencyStoreAcceptancePayloadOverrides {
                input_form: Some(payload.input_form.clone()),
                operation_slots: None,
            },
        );
        let Ok(output_form) = accept_idempotency_store_forms(
            &IdempotencyStoreAcceptanceDeps,
            IdempotencyStoreAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params.clone(),
            },
            acceptance_payload,
        ) else {
            return Err(receipt_err(
                OperationScopedReceiptSlot::Universal {
                    operation_kind: op_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                },
                extract_input_slots(payload.input),
            ));
        };

        let namespace = params.plan_params.namespace().clone();
        let lease_ms = params.plan_params.timing_policy().lease_duration_millis();
        let retention_ms = params
            .plan_params
            .timing_policy()
            .retention_duration_millis();
        let mut guard = self.state.lock().expect("reference store mutex");

        match (payload.input_form, payload.input) {
            (
                IdempotencyStoreInputForm::AcquireStageLease {
                    scope_kind,
                    fingerprint_slots,
                    custody_slots,
                    deduplication_form,
                    expected_outcome_form,
                },
                IdempotencyStoreInput::AcquireStageLease(req),
            ) => {
                if req.stage_key.scope_kind() != scope_kind
                    || req.input_fingerprint.slot_forms() != fingerprint_slots
                    || req.single_use_custody_inputs.len() != custody_slots.len()
                    || req
                        .deduplication_identity
                        .as_ref()
                        .map(ServiceDeduplicationIdentity::form_descriptor)
                        != deduplication_form
                    || req.expected_outcome_form != expected_outcome_form
                    || !req
                        .deduplication_identity
                        .as_ref()
                        .is_none_or(dedup_valid_for_receipt)
                    || !req
                        .single_use_custody_inputs
                        .iter()
                        .zip(custody_slots.iter())
                        .all(|(s, f)| slot_valid_for_receipt(s, *f))
                {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::StageTable {
                            stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                            rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                        },
                        req.single_use_custody_inputs,
                    ));
                }
                let key_pair = (namespace.clone(), req.stage_key);
                if let Some(existing) = guard.stages.get(&key_pair) {
                    let cmp =
                        StagePayloadComparison::try_new(StagePayloadComparisonConstructorParams {
                            namespace,
                            stage_key: req.stage_key,
                            recorded_fingerprint: existing
                                .input_fingerprint
                                .composite_fingerprint(),
                            presented_fingerprint: req.input_fingerprint.composite_fingerprint(),
                            recorded_deduplication: existing.deduplication_identity.clone(),
                            presented_deduplication: req.deduplication_identity.clone(),
                        })
                        .expect("stage payload comparison");
                    if let ClassifiedStagePayload::Mismatched(witness) =
                        StagePayloadMismatchWitness::classify(cmp)
                    {
                        let ctx = KeyPayloadMismatchContext::from_mismatch_witness(
                            KeyPayloadMismatchFromWitnessParams { witness: *witness },
                        );
                        return Err(IdempotencyStoreError::from_pre_custody_refusal(
                            PreCustodyRefusalErrorParams {
                                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                                refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(
                                    Box::new(ctx),
                                ),
                                unconsumed_single_use_slots: req.single_use_custody_inputs,
                            },
                        ));
                    }
                    if let Some(settled) = existing.settled_outcome.clone() {
                        return match ObservedSettlementOutcomeRecord::classify(settled) {
                            ClassifiedOutcomeRecord::OutputProducts(record) => {
                                let replay = build_replay_payload(existing, *record);
                                Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                                    StageLeaseOrReplayResponse {
                                        output_form,
                                        decision: StageLeaseAcquisitionDecision::SettledReplay(
                                            Box::new(replay),
                                        ),
                                    },
                                )))
                            }
                            ClassifiedOutcomeRecord::ObservedSettlement(observed) => {
                                Err(IdempotencyStoreError::from_replayed_failure(
                                    ReplayedFailureErrorParams {
                                        disposition:
                                            IdempotencyStorePreCustodyDisposition::ValueRefusal,
                                        operation_kind:
                                            IdempotencyStoreOperationKind::AcquireStageLease,
                                        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                                        observed_outcome: *observed,
                                    },
                                ))
                            }
                        };
                    }
                }
                let granted_at = req.stage_key.issued_at_unix_millis() + 100;
                let expires_at = granted_at + lease_ms;
                let confirmations = req
                    .single_use_custody_inputs
                    .iter()
                    .map(|s| make_confirmation(s.slot_index(), s.slot_form()))
                    .collect();
                let token = FencingToken::initial();
                guard.stages.insert(
                    key_pair,
                    StoredStageEntry {
                        input_fingerprint: req.input_fingerprint,
                        deduplication_identity: req.deduplication_identity,
                        active_token: token,
                        lease_expires_at: expires_at,
                        in_flight_inputs: req.single_use_custody_inputs,
                        settled_outcome: None,
                        retention_expires_at: None,
                        unclaimed_outputs: BTreeMap::new(),
                    },
                );
                Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                    StageLeaseOrReplayResponse {
                        output_form,
                        decision: StageLeaseAcquisitionDecision::LeaseGranted(Box::new(
                            StageLeaseGrant {
                                stage_key: req.stage_key,
                                active_fencing_token: token,
                                previous_lapsed_token: None,
                                granted_at_unix_millis: granted_at,
                                lease_expires_at_unix_millis: expires_at,
                                custody_confirmations: confirmations,
                            },
                        )),
                    },
                )))
            }
            (
                IdempotencyStoreInputForm::ResumeStageByKey { scope_kind, .. },
                IdempotencyStoreInput::ResumeStageByKey(req),
            ) => {
                if req.stage_key.scope_kind() != scope_kind {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::Universal {
                            operation_kind: op_kind,
                            rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                        },
                        Vec::new(),
                    ));
                }
                let entry = guard
                    .stages
                    .get(&(namespace, req.stage_key))
                    .expect("stage exists in producer/consumer replay test");
                let settled = entry
                    .settled_outcome
                    .clone()
                    .expect("settled record exists on resume replay");
                match ObservedSettlementOutcomeRecord::classify(settled) {
                    ClassifiedOutcomeRecord::OutputProducts(record) => {
                        let replay = build_replay_payload(entry, *record);
                        Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
                            StageResumedOrReplayResponse {
                                output_form,
                                decision: StageResumeDecision::SettledReplay(Box::new(replay)),
                            },
                        )))
                    }
                    ClassifiedOutcomeRecord::ObservedSettlement(observed) => Err(
                        IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
                            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                            observed_outcome: *observed,
                        }),
                    ),
                }
            }
            (
                IdempotencyStoreInputForm::RenewStageLease { scope_kind },
                IdempotencyStoreInput::RenewStageLease(req),
            ) => {
                if req.stage_key.scope_kind() != scope_kind {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::Universal {
                            operation_kind: op_kind,
                            rejected_slot: IdempotencyStoreUniversalSlotKind::TargetTable,
                        },
                        Vec::new(),
                    ));
                }
                let entry = guard
                    .stages
                    .get_mut(&(namespace, req.stage_key))
                    .expect("stage exists on renew");
                let renewed_at = req.stage_key.issued_at_unix_millis() + 500;
                entry.lease_expires_at = renewed_at + lease_ms;
                Ok(IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
                    StageLeaseRenewedResponse {
                        output_form,
                        stage_key: req.stage_key,
                        active_fencing_token: entry.active_token,
                        renewed_at_unix_millis: renewed_at,
                        lease_expires_at_unix_millis: entry.lease_expires_at,
                    },
                )))
            }
            (
                IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind,
                    outcome_form,
                    ..
                },
                IdempotencyStoreInput::SettleStageOutcome(req),
            ) => {
                let stage_key = req.outcome_record.stage_key();
                if stage_key.scope_kind() != scope_kind
                    || req.outcome_record.namespace() != &namespace
                    || req.fencing_token != req.outcome_record.fencing_token()
                    || !req.outcome_record.matches_form(&outcome_form)
                {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::StageTable {
                            stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                            rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                        },
                        req.single_use_output_custody,
                    ));
                }
                let entry = guard
                    .stages
                    .get_mut(&(namespace, stage_key))
                    .expect("stage exists on settle");
                let settled_at = req.outcome_record.settled_at_unix_millis();
                let retention_expires = settled_at + retention_ms;
                let (outcome_kind, fact_kind, released_slots) =
                    match req.outcome_record.envelope().payload() {
                        SettlementOutcomePayload::OutputProducts { .. } => {
                            (SettlementOutcomeKind::OutputProducts, None, Vec::new())
                        }
                        SettlementOutcomePayload::ObservedSettlement(obs) => {
                            let fact = obs.fact_kind();
                            let released = if fact == ObservedSettlementFactKind::NoEffectObserved {
                                std::mem::take(&mut entry.in_flight_inputs)
                            } else {
                                entry.in_flight_inputs.clear();
                                Vec::new()
                            };
                            (
                                SettlementOutcomeKind::ObservedServiceSettlement,
                                Some(fact),
                                released,
                            )
                        }
                    };
                let confirmations: Vec<_> = req
                    .single_use_output_custody
                    .iter()
                    .map(|s| make_confirmation(s.slot_index(), s.slot_form()))
                    .collect();
                for out_slot in req.single_use_output_custody {
                    entry
                        .unclaimed_outputs
                        .insert(out_slot.slot_index(), out_slot);
                }
                entry.settled_outcome = Some(req.outcome_record);
                entry.retention_expires_at = Some(retention_expires);
                Ok(IdempotencyStoreOutput::StageOutcomeSettled(Box::new(
                    StageOutcomeSettledResponse {
                        output_form,
                        stage_key,
                        settled_fencing_token: req.fencing_token,
                        outcome_kind,
                        observed_fact_kind: fact_kind,
                        settled_at_unix_millis: settled_at,
                        retention_expires_at_unix_millis: retention_expires,
                        output_custody_confirmations: confirmations,
                        released_unconsumed_inputs: RecoveredSingleUseInputs::from_custody_slots(
                            released_slots,
                        ),
                    },
                )))
            }
            (
                IdempotencyStoreInputForm::ClaimSingleUseOutputs {
                    scope_kind,
                    claimed_output_slots,
                },
                IdempotencyStoreInput::ClaimSingleUseOutputs(req),
            ) => {
                if req.stage_key.scope_kind() != scope_kind
                    || req.requested_slots.len() != claimed_output_slots.len()
                {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::StageTable {
                            stage_operation:
                                IdempotencyStoreStageOperationKind::ClaimSingleUseOutputs,
                            rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
                        },
                        Vec::new(),
                    ));
                }
                let entry = guard
                    .stages
                    .get_mut(&(namespace, req.stage_key))
                    .expect("settled stage exists on claim");
                let mut claimed = Vec::with_capacity(req.requested_slots.len());
                for decl in &req.requested_slots {
                    let slot = entry
                        .unclaimed_outputs
                        .remove(&decl.slot_index())
                        .expect("unclaimed output slot exists");
                    claimed.push(slot);
                }
                Ok(IdempotencyStoreOutput::SingleUseOutputsClaimed(Box::new(
                    SingleUseOutputsClaimedResponse {
                        output_form,
                        stage_key: req.stage_key,
                        claimed_at_unix_millis: req.stage_key.issued_at_unix_millis() + 2_000,
                        claimed_outputs: RecoveredSingleUseInputs::from_custody_slots(claimed),
                    },
                )))
            }
            (
                IdempotencyStoreInputForm::CheckpointSagaRun {
                    scope_kind,
                    record_version,
                    compensable_stage_count,
                },
                IdempotencyStoreInput::CheckpointSagaRun(req),
            ) => {
                let record = match req.transition {
                    SagaCheckpointTransition::InitialGrant(rec)
                    | SagaCheckpointTransition::FencedUpdate(rec) => *rec,
                    SagaCheckpointTransition::ReclaimLapsed { run_key } => guard
                        .sagas
                        .get(&(namespace.clone(), run_key))
                        .expect("saga exists")
                        .progress_record
                        .clone(),
                };
                if record.run_key().scope_kind() != scope_kind
                    || record.namespace() != &namespace
                    || record.record_version() != record_version
                    || record.compensable_stages().len() != usize::from(compensable_stage_count)
                {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::SagaProgressCheckpoint,
                        Vec::new(),
                    ));
                }
                let token = record.fencing_token();
                let is_terminal = matches!(
                    record.lifecycle_state(),
                    SagaRunLifecycleState::Completed | SagaRunLifecycleState::CompensatedAborted
                );
                let (lease_exp, ret_exp) = if is_terminal {
                    (None, Some(record.updated_at_unix_millis() + retention_ms))
                } else {
                    (Some(record.updated_at_unix_millis() + lease_ms), None)
                };
                guard.sagas.insert(
                    (namespace, record.run_key()),
                    StoredSagaEntry {
                        progress_record: record.clone(),
                        active_token: token,
                    },
                );
                let _ = guard
                    .sagas
                    .get(&(record.namespace().clone(), record.run_key()))
                    .map(|e| e.active_token);
                Ok(IdempotencyStoreOutput::SagaRunCheckpointed(Box::new(
                    SagaRunCheckpointedResponse {
                        output_form: IdempotencyStoreOutputForm::SagaRunCheckpointed {
                            namespace: record.namespace().clone(),
                            scope_kind,
                            record_version,
                            compensable_stage_count,
                        },
                        progress_record: record,
                        active_fencing_token: token,
                        previous_lapsed_token: None,
                        lease_expires_at_unix_millis: lease_exp,
                        retention_expires_at_unix_millis: ret_exp,
                    },
                )))
            }
            (
                IdempotencyStoreInputForm::ListLapsedRecords {
                    table_kind,
                    max_records,
                },
                IdempotencyStoreInput::ListLapsedRecords(req),
            ) => {
                if req.table_kind != table_kind || req.batch_limit != max_records {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::Universal {
                            operation_kind: op_kind,
                            rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                        },
                        Vec::new(),
                    ));
                }
                let _ = IdempotencyRecordTableKind::StageLeasesAndOutcomes;
                Ok(IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
                    LapsedRecordsListedResponse {
                        output_form,
                        table_kind,
                        observed_at_unix_millis: 1_700_000_002_000,
                        entries: Vec::new(),
                        next_cursor: None,
                    },
                )))
            }
            (
                IdempotencyStoreInputForm::PurgeExpiredRecords {
                    table_kind,
                    max_records,
                },
                IdempotencyStoreInput::PurgeExpiredRecords(req),
            ) => {
                if req.table_kind != table_kind || req.batch_limit != max_records {
                    return Err(receipt_err(
                        OperationScopedReceiptSlot::Universal {
                            operation_kind: op_kind,
                            rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                        },
                        Vec::new(),
                    ));
                }
                Ok(IdempotencyStoreOutput::ExpiredRecordsPurged(
                    ExpiredRecordsPurgedResponse {
                        output_form,
                        table_kind,
                        purged_at_unix_millis: 1_700_000_003_000,
                        purged_record_count: 0,
                        erased_encrypted_slot_count: 0,
                        has_more_expired: false,
                    },
                ))
            }
            (
                IdempotencyStoreInputForm::AcquireStageLease { .. }
                | IdempotencyStoreInputForm::ResumeStageByKey { .. }
                | IdempotencyStoreInputForm::RenewStageLease { .. }
                | IdempotencyStoreInputForm::SettleStageOutcome { .. }
                | IdempotencyStoreInputForm::ClaimSingleUseOutputs { .. }
                | IdempotencyStoreInputForm::CheckpointSagaRun { .. }
                | IdempotencyStoreInputForm::ListLapsedRecords { .. }
                | IdempotencyStoreInputForm::PurgeExpiredRecords { .. },
                other @ (IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_)),
            ) => Err(receipt_err(
                OperationScopedReceiptSlot::Universal {
                    operation_kind: op_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                },
                extract_input_slots(other),
            )),
        }
    }
}
