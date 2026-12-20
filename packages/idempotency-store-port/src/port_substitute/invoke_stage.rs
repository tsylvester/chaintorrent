//! `IIdempotencyStorePort::invoke` dispatch and `AcquireStageLease` handler for [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{FencingToken, SettlementOutcomePayload};

use crate::declaration::{
    ClassifiedOutcomeRecord, ClassifiedStageLease, ClassifiedStagePayload,
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStoreOutputForm, IdempotencyStorePlanParams, InFlightRecordLease, LapsedRecordLease,
    LapsedStageLease, NamespacedStageKey, NamespacedStageKeyConstructorParams,
    ObserveStageLeaseParams, ObservedSettlementOutcomeRecord, ObservedStageLease,
    StageLeaseGrantParams, StagePayloadComparison, StagePayloadFromStageKeyParams,
    StagePayloadMismatchWitness,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind,
    IdempotencyStoreUniversalSlotKind, KeyPayloadMismatchContext,
    KeyPayloadMismatchFromWitnessParams, LeaseLapsedContext, LeaseLapsedFromWitnessParams,
    LiveLeaseConflictContext, LiveLeaseConflictFromLeaseParams, OperationScopedReceiptSlot,
    RecordAlreadySettledContext, RecordAlreadySettledFromRecordParams, ReplayedFailureErrorParams,
    SettledRecordConflictSource,
};
use crate::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn, SettledStageReplay,
    StageLeaseAcquisitionDecision, StageLeaseGrant, StageLeaseOrReplayResponse,
};

use super::custody_codec::persist_custody_slots;
use super::identifiers_and_errors::lock_state;
use super::intake_and_tracing::{
    accept_intake_forms, emit_error_outcome_event, emit_setting_event, emit_success_outcome_event,
    extract_payload_run_key, extract_unconsumed_single_use_slots, post_custody_member_err,
    pre_custody_member_err, pre_custody_receipt_err, pre_custody_refusal_err,
    validate_envelope_and_receipts,
};
use super::interface::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteMemberError,
    IdempotencyStoreSubstituteState, UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
};
use super::interface_contract::PersistedCustodyBatch;
use super::interface_substitute::{
    StoredInFlightStage, StoredSettledStage, StoredStageRecord, SubstituteStoreState,
};
use super::invoke_maintenance::{handle_list_lapsed_records, handle_purge_expired_records};
use super::invoke_resume_and_renew::{handle_renew_stage_lease, handle_resume_stage_by_key};
use super::invoke_saga_and_maintenance::handle_checkpoint_saga_run;
use super::invoke_settle_and_claim::{
    handle_claim_single_use_outputs, handle_settle_stage_outcome,
};

impl IIdempotencyStorePort for IdempotencyStorePortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let operation_kind = payload.input_form.operation_kind();
        let run_key = extract_payload_run_key(&payload.input);
        let span = tracing::debug_span!(
            "idempotency_store_substitute_invoke",
            run_key_scope = run_key.map_or("table_scan", |key| key.scope_kind().name()),
            run_key_issued_at_unix_millis =
                run_key.map_or(0_u64, |key| key.issued_at_unix_millis()),
            stage_namespace = params.plan_params.namespace().as_str(),
            operation = operation_kind.name(),
            member_identifier = self.declaration.identifier().name(),
        );
        let result = span.in_scope(|| self.invoke_sync(params, payload));
        Box::pin(std::future::ready(result))
    }
}

pub(super) struct InvokeContext<'a> {
    pub(super) substitute: &'a IdempotencyStorePortSubstitute,
    pub(super) plan_params: &'a IdempotencyStorePlanParams,
    pub(super) output_form: IdempotencyStoreOutputForm,
    pub(super) state: &'a mut SubstituteStoreState,
}

impl IdempotencyStorePortSubstitute {
    fn invoke_sync(
        &self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStorePortReturn {
        let operation_kind = payload.input_form.operation_kind();
        let member_id = self.declaration.identifier();
        let mut guard = lock_state(&self.shared_state);

        match guard.active_state {
            IdempotencyStoreSubstituteState::PreCustodyUnavailable => {
                return Err(pre_custody_member_err(
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind,
                    member_id,
                    IdempotencyStoreSubstituteMemberError::StorageBackendOffline { operation_kind },
                    extract_unconsumed_single_use_slots(payload.input),
                ));
            }
            IdempotencyStoreSubstituteState::PreCustodyValueRejected => {
                return Err(pre_custody_member_err(
                    IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind,
                    member_id,
                    IdempotencyStoreSubstituteMemberError::AdapterPolicyRejected { operation_kind },
                    extract_unconsumed_single_use_slots(payload.input),
                ));
            }
            IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion
                if !matches!(
                    operation_kind,
                    IdempotencyStoreOperationKind::AcquireStageLease
                        | IdempotencyStoreOperationKind::ResumeStageByKey
                        | IdempotencyStoreOperationKind::ClaimSingleUseOutputs
                ) =>
            {
                return Err(pre_custody_member_err(
                    IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    operation_kind,
                    member_id,
                    IdempotencyStoreSubstituteMemberError::UnreadableRetainedRecordVersion {
                        unsupported_version_tag: UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
                    },
                    extract_unconsumed_single_use_slots(payload.input),
                ));
            }
            IdempotencyStoreSubstituteState::Healthy
            | IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit
            | IdempotencyStoreSubstituteState::PostSettlementNotificationLost
            | IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion => {}
        }

        if let Some(confined) = &self.confined_namespace
            && confined != params.plan_params.namespace()
        {
            return Err(pre_custody_receipt_err(
                member_id,
                OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
                },
                None,
                extract_unconsumed_single_use_slots(payload.input),
            ));
        }

        let output_form = match accept_intake_forms(
            &self.declaration,
            &params.plan_params,
            &payload.input_form,
        ) {
            Ok(form) => form,
            Err(target) => {
                return Err(pre_custody_receipt_err(
                    member_id,
                    target,
                    None,
                    extract_unconsumed_single_use_slots(payload.input),
                ));
            }
        };

        if let Err(target) = validate_envelope_and_receipts(&params.plan_params, &payload) {
            return Err(pre_custody_receipt_err(
                member_id,
                target,
                None,
                extract_unconsumed_single_use_slots(payload.input),
            ));
        }

        let telemetry_output_form = output_form.clone();
        let ctx = InvokeContext {
            substitute: self,
            plan_params: &params.plan_params,
            output_form,
            state: &mut guard,
        };

        let result = match (payload.input_form, payload.input) {
            (
                IdempotencyStoreInputForm::AcquireStageLease { .. },
                IdempotencyStoreInput::AcquireStageLease(req),
            ) => handle_acquire_stage_lease(ctx, *req),
            (
                IdempotencyStoreInputForm::ResumeStageByKey {
                    custodied_input_slots,
                    expected_outcome_form,
                    ..
                },
                IdempotencyStoreInput::ResumeStageByKey(req),
            ) => handle_resume_stage_by_key(
                ctx,
                *req,
                &custodied_input_slots,
                &expected_outcome_form,
            ),
            (
                IdempotencyStoreInputForm::RenewStageLease { .. },
                IdempotencyStoreInput::RenewStageLease(req),
            ) => handle_renew_stage_lease(ctx, req),
            (
                IdempotencyStoreInputForm::SettleStageOutcome { .. },
                IdempotencyStoreInput::SettleStageOutcome(req),
            ) => handle_settle_stage_outcome(ctx, *req),
            (
                IdempotencyStoreInputForm::ClaimSingleUseOutputs { .. },
                IdempotencyStoreInput::ClaimSingleUseOutputs(req),
            ) => handle_claim_single_use_outputs(ctx, *req),
            (
                IdempotencyStoreInputForm::CheckpointSagaRun { .. },
                IdempotencyStoreInput::CheckpointSagaRun(req),
            ) => handle_checkpoint_saga_run(ctx, *req),
            (
                IdempotencyStoreInputForm::ListLapsedRecords { .. },
                IdempotencyStoreInput::ListLapsedRecords(req),
            ) => handle_list_lapsed_records(ctx, *req),
            (
                IdempotencyStoreInputForm::PurgeExpiredRecords { .. },
                IdempotencyStoreInput::PurgeExpiredRecords(req),
            ) => handle_purge_expired_records(ctx, req),
            (
                IdempotencyStoreInputForm::AcquireStageLease { .. }
                | IdempotencyStoreInputForm::ResumeStageByKey { .. }
                | IdempotencyStoreInputForm::RenewStageLease { .. }
                | IdempotencyStoreInputForm::SettleStageOutcome { .. }
                | IdempotencyStoreInputForm::ClaimSingleUseOutputs { .. }
                | IdempotencyStoreInputForm::CheckpointSagaRun { .. }
                | IdempotencyStoreInputForm::ListLapsedRecords { .. }
                | IdempotencyStoreInputForm::PurgeExpiredRecords { .. },
                IdempotencyStoreInput::AcquireStageLease(_)
                | IdempotencyStoreInput::ResumeStageByKey(_)
                | IdempotencyStoreInput::RenewStageLease(_)
                | IdempotencyStoreInput::SettleStageOutcome(_)
                | IdempotencyStoreInput::ClaimSingleUseOutputs(_)
                | IdempotencyStoreInput::CheckpointSagaRun(_)
                | IdempotencyStoreInput::ListLapsedRecords(_)
                | IdempotencyStoreInput::PurgeExpiredRecords(_),
            ) => Err(pre_custody_receipt_err(
                member_id,
                OperationScopedReceiptSlot::Universal {
                    operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                },
                None,
                Vec::new(),
            )),
        };

        if result.is_ok() {
            emit_success_outcome_event(&telemetry_output_form);
        }
        result
    }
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
    settled: &StoredSettledStage,
    operation_kind: IdempotencyStoreOperationKind,
    member_id: IdempotencyStoreIdentifier,
) -> Result<SettledStageReplay, IdempotencyStoreError> {
    match ObservedSettlementOutcomeRecord::classify(settled.outcome_record.clone()) {
        ClassifiedOutcomeRecord::OutputProducts(outcome_record) => Ok(SettledStageReplay {
            outcome_record: *outcome_record,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
            output_slot_statuses: settled.output_slot_statuses.clone(),
        }),
        ClassifiedOutcomeRecord::ObservedSettlement(observed) => {
            let err = IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind,
                member_identifier: Some(member_id),
                observed_outcome: *observed,
            });
            emit_error_outcome_event(&err);
            Err(err)
        }
    }
}

fn handle_acquire_stage_lease(
    ctx: InvokeContext<'_>,
    req: AcquireStageLeaseRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::AcquireStageLease;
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
            req.single_use_custody_inputs,
        ));
    }

    let existing_decision = ctx
        .state
        .stage_records
        .get(&namespace)
        .and_then(|ns_map| ns_map.get(&req.stage_key));

    let mut previous_lapsed_token: Option<FencingToken> = None;
    let mut next_token = FencingToken::initial();

    if let Some(existing) = existing_decision {
        let (recorded_fp, recorded_dedup, existing_stage_key) = match existing {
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
                member_id,
                IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(mismatch_ctx)),
                req.single_use_custody_inputs,
            ));
        }

        match existing {
            StoredStageRecord::Settled(settled) => {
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
                        member_id,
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
                        member_id,
                        OperationScopedReceiptSlot::StageTable {
                            stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                            rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                        },
                        None,
                        Vec::new(),
                    ));
                }
                let replay = replay_settled_stage(settled, op, member_id)?;
                return Ok(IdempotencyStoreOutput::StageLeaseOrReplay(Box::new(
                    StageLeaseOrReplayResponse {
                        output_form: ctx.output_form,
                        decision: StageLeaseAcquisitionDecision::SettledReplay(Box::new(replay)),
                    },
                )));
            }
            StoredStageRecord::InFlight(in_flight) => {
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
                        return Err(pre_custody_refusal_err(
                            op,
                            member_id,
                            IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                                live_ctx,
                            )),
                            req.single_use_custody_inputs,
                        ));
                    }
                    ClassifiedStageLease::Lapsed(lapsed) => {
                        if !in_flight.custody_slots.is_empty()
                            || !req.single_use_custody_inputs.is_empty()
                        {
                            emit_setting_event("timing_policy.lease_duration_millis", op);
                            let lapsed_ctx = LeaseLapsedContext::from_lapsed_lease(
                                LeaseLapsedFromWitnessParams {
                                    lapsed_lease: LapsedRecordLease::Stage(lapsed),
                                },
                            );
                            return Err(pre_custody_refusal_err(
                                op,
                                member_id,
                                IdempotencyStorePreCustodyRefusal::LeaseLapsed(Box::new(
                                    lapsed_ctx,
                                )),
                                req.single_use_custody_inputs,
                            ));
                        }
                        let prior = lapsed.lapsed_fencing_token();
                        let Ok(advanced) = prior.advance() else {
                            return Err(pre_custody_member_err(
                                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                                op,
                                member_id,
                                IdempotencyStoreSubstituteMemberError::FencingSequenceExhausted {
                                    last_issued_token: prior,
                                },
                                req.single_use_custody_inputs,
                            ));
                        };
                        previous_lapsed_token = Some(prior);
                        next_token = advanced;
                        emit_setting_event("timing_policy.lease_duration_millis", op);
                    }
                }
            }
        }
    }

    let granted_at_unix_millis = observed_now.max(req.stage_key.issued_at_unix_millis());
    let namespaced_stage_key =
        match NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
            namespace: namespace.clone(),
            stage_key: req.stage_key,
        }) {
            Ok(key) => key,
            Err(err) => {
                return Err(pre_custody_receipt_err(
                    member_id,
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
                member_id,
                OperationScopedReceiptSlot::Universal {
                    operation_kind: op,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                },
                Some(err),
                req.single_use_custody_inputs,
            ));
        }
    };

    let (custody_slots, custody_confirmations) = match persist_custody_slots(
        &ctx.substitute.wrapping_key,
        &mut ctx.state.next_cipher_nonce,
        req.single_use_custody_inputs,
    ) {
        Ok(PersistedCustodyBatch {
            persisted_slots,
            confirmations,
        }) => (persisted_slots, confirmations),
        Err(member_error) => {
            return Err(post_custody_member_err(
                IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                op,
                member_id,
                member_error,
            ));
        }
    };

    let newly_encrypted = u32::try_from(
        custody_slots
            .iter()
            .filter(|slot| slot.encrypted_at_rest)
            .count(),
    )
    .unwrap_or(u32::MAX);
    ctx.state.active_encrypted_custody_slot_count = ctx
        .state
        .active_encrypted_custody_slot_count
        .saturating_add(newly_encrypted);

    let lease_expires_at_unix_millis = lease.lease_expires_at_unix_millis();
    ctx.state
        .stage_records
        .entry(namespace)
        .or_default()
        .insert(
            req.stage_key,
            StoredStageRecord::InFlight(Box::new(StoredInFlightStage {
                lease,
                input_fingerprint: req.input_fingerprint,
                deduplication_identity: req.deduplication_identity,
                expected_outcome_form: req.expected_outcome_form,
                custody_slots,
            })),
        );

    if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op },
        ));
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
                custody_confirmations,
            })),
        },
    )))
}
