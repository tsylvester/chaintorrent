//! Data-only committed-output and observed-failure `SettleStageOutcome` helpers and stage-error classification for [`super::engine`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedServiceSettlement,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload, ResumedInFlightStage,
    SettleStageOutcomeRequest,
};

use crate::declaration::{ResolutionStageOutput, ResolutionStageOutputForm};
use crate::error::{
    ResolutionStageDisposition, ResolutionStageError, ResolutionStageRefusalDetail,
};

use super::codec::verify_and_encode_stage_output;
use super::interface::{
    ExpectedLapsedRecordsListedReturn, ExpectedStageOutcomeSettledReturn,
    ExpectedStageResumedOrReplayReturn, ReconciledObservedFailure, ReconciledSettledOutput,
    ReconciledUnresolvableRecord, ResolutionStageReconcileDeps, ResolutionStageReconcileEntry,
    ResolutionStageReconcileError, ResolutionStageReconcileMember, ResolutionStageReconcileOutcome,
    ResolutionStageReconcileParams, ResolutionStageUnresolvableCause,
};
use super::telemetry::{emit_entry_escalation_event, emit_entry_outcome_event};

pub(super) struct ReconcileRunContext<'a> {
    pub(super) deps: &'a ResolutionStageReconcileDeps,
    pub(super) params: &'a ResolutionStageReconcileParams,
    pub(super) registered_member: &'a ResolutionStageReconcileMember,
    pub(super) expected_output_form: ResolutionStageOutputForm,
    pub(super) slot_zero_declaration: OutcomeOutputSlotDeclaration,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) reconciled_at_unix_millis: u64,
}

pub(super) struct SingleRecordResult {
    pub(super) entry: ResolutionStageReconcileEntry,
    pub(super) observed_at_unix_millis: u64,
}

pub(super) enum StageErrorAction {
    SettleObservation(ObservedServiceSettlement),
    SettleNoEffect,
    DeferForRetry,
    EscalateUnresolvable,
}

pub(super) const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(r) => r.output_form.operation_kind(),
        IdempotencyStoreOutput::StageResumedOrReplay(r) => r.output_form.operation_kind(),
        IdempotencyStoreOutput::StageLeaseRenewed(r) => r.output_form.operation_kind(),
        IdempotencyStoreOutput::StageOutcomeSettled(r) => r.output_form.operation_kind(),
        IdempotencyStoreOutput::SingleUseOutputsClaimed(r) => r.output_form.operation_kind(),
        IdempotencyStoreOutput::SagaRunCheckpointed(r) => r.output_form.operation_kind(),
        IdempotencyStoreOutput::LapsedRecordsListed(r) => r.output_form.operation_kind(),
        IdempotencyStoreOutput::ExpiredRecordsPurged(r) => r.output_form.operation_kind(),
    }
}

pub(super) fn expect_lapsed_records_listed(
    output: IdempotencyStoreOutput,
) -> ExpectedLapsedRecordsListedReturn {
    match output {
        IdempotencyStoreOutput::LapsedRecordsListed(listed) => Ok(listed),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(ResolutionStageReconcileError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn expect_stage_resumed_or_replay(
    output: IdempotencyStoreOutput,
) -> ExpectedStageResumedOrReplayReturn {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(ResolutionStageUnresolvableCause::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn expect_stage_outcome_settled(
    output: IdempotencyStoreOutput,
) -> ExpectedStageOutcomeSettledReturn {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(ResolutionStageUnresolvableCause::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                actual_operation: store_output_operation_kind(&other),
            })
        }
    }
}

pub(super) fn classify_stage_error(stage_error: &ResolutionStageError) -> StageErrorAction {
    match stage_error.disposition() {
        ResolutionStageDisposition::ValueRefusal => match stage_error.refusal_detail() {
            Some(ResolutionStageRefusalDetail::ReplayedFailure { outcome }) => {
                StageErrorAction::SettleObservation(outcome.observation().clone())
            }
            Some(
                ResolutionStageRefusalDetail::LiveLeaseConflict
                | ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ) => StageErrorAction::DeferForRetry,
            Some(
                ResolutionStageRefusalDetail::ReceiptFormRefusal { .. }
                | ResolutionStageRefusalDetail::UnselectedIdentifier { .. }
                | ResolutionStageRefusalDetail::KeyPayloadMismatch
                | ResolutionStageRefusalDetail::CrossSlotRelationViolation { .. }
                | ResolutionStageRefusalDetail::AllSourcesExhausted { .. }
                | ResolutionStageRefusalDetail::SourceOrderViolation { .. }
                | ResolutionStageRefusalDetail::PlaintextCasIsolationViolation { .. }
                | ResolutionStageRefusalDetail::PlaintextIntegrityMismatch { .. }
                | ResolutionStageRefusalDetail::CiphertextAuthorizationRequired { .. }
                | ResolutionStageRefusalDetail::UpstreamServeBlockedByBackgroundWork { .. }
                | ResolutionStageRefusalDetail::CompetingAliasRootsUnresolved { .. }
                | ResolutionStageRefusalDetail::GrantRequestAssetRefused { .. }
                | ResolutionStageRefusalDetail::DeadDeploymentRootDetected { .. }
                | ResolutionStageRefusalDetail::PrefetchDeferredByConstraint { .. }
                | ResolutionStageRefusalDetail::SetMatchDeploymentMismatch { .. }
                | ResolutionStageRefusalDetail::IndependenceEvaluationIncomplete { .. }
                | ResolutionStageRefusalDetail::HealthProbeComponentUnready { .. }
                | ResolutionStageRefusalDetail::CacheOnlyModeViolation { .. },
            )
            | None => StageErrorAction::SettleNoEffect,
        },
        ResolutionStageDisposition::PreEffectFailure => StageErrorAction::DeferForRetry,
        ResolutionStageDisposition::SettledPostEffectFailure => {
            match stage_error.refusal_detail() {
                Some(ResolutionStageRefusalDetail::ReplayedFailure { outcome }) => {
                    StageErrorAction::SettleObservation(outcome.observation().clone())
                }
                Some(
                    ResolutionStageRefusalDetail::ReceiptFormRefusal { .. }
                    | ResolutionStageRefusalDetail::UnselectedIdentifier { .. }
                    | ResolutionStageRefusalDetail::LiveLeaseConflict
                    | ResolutionStageRefusalDetail::KeyPayloadMismatch
                    | ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput
                    | ResolutionStageRefusalDetail::CrossSlotRelationViolation { .. }
                    | ResolutionStageRefusalDetail::AllSourcesExhausted { .. }
                    | ResolutionStageRefusalDetail::SourceOrderViolation { .. }
                    | ResolutionStageRefusalDetail::PlaintextCasIsolationViolation { .. }
                    | ResolutionStageRefusalDetail::PlaintextIntegrityMismatch { .. }
                    | ResolutionStageRefusalDetail::CiphertextAuthorizationRequired { .. }
                    | ResolutionStageRefusalDetail::UpstreamServeBlockedByBackgroundWork { .. }
                    | ResolutionStageRefusalDetail::CompetingAliasRootsUnresolved { .. }
                    | ResolutionStageRefusalDetail::GrantRequestAssetRefused { .. }
                    | ResolutionStageRefusalDetail::DeadDeploymentRootDetected { .. }
                    | ResolutionStageRefusalDetail::PrefetchDeferredByConstraint { .. }
                    | ResolutionStageRefusalDetail::SetMatchDeploymentMismatch { .. }
                    | ResolutionStageRefusalDetail::IndependenceEvaluationIncomplete { .. }
                    | ResolutionStageRefusalDetail::HealthProbeComponentUnready { .. }
                    | ResolutionStageRefusalDetail::CacheOnlyModeViolation { .. },
                )
                | None => StageErrorAction::EscalateUnresolvable,
            }
        }
        ResolutionStageDisposition::AmbiguousInFlightFailure => {
            StageErrorAction::EscalateUnresolvable
        }
    }
}

pub(super) fn make_unresolvable_entry(
    stage_key: ExecutionStageIdempotencyKey,
    previous_lapsed_token: Option<FencingToken>,
    reclaimed_fencing_token: Option<FencingToken>,
    cause: ResolutionStageUnresolvableCause,
    observed_at_unix_millis: u64,
    reconciled_at_unix_millis: u64,
) -> SingleRecordResult {
    let duration_millis = observed_at_unix_millis.saturating_sub(reconciled_at_unix_millis);
    emit_entry_escalation_event(stage_key, &cause, duration_millis);
    SingleRecordResult {
        entry: ResolutionStageReconcileEntry {
            stage_key,
            outcome: ResolutionStageReconcileOutcome::UnresolvableForEscalation(Box::new(
                ReconciledUnresolvableRecord {
                    previous_lapsed_token,
                    reclaimed_fencing_token,
                    cause,
                },
            )),
        },
        observed_at_unix_millis,
    }
}

pub(super) async fn settle_committed_output(
    ctx: &ReconcileRunContext<'_>,
    stage_key: ExecutionStageIdempotencyKey,
    resumed: ResumedInFlightStage,
    stage_output: ResolutionStageOutput,
) -> SingleRecordResult {
    let observed_base = ctx
        .reconciled_at_unix_millis
        .max(resumed.granted_at_unix_millis);
    let previous = Some(resumed.previous_lapsed_token);
    let reclaimed = Some(resumed.active_fencing_token);
    let expected_op = ctx.params.plan_parameters.operation_kind();

    if stage_output.operation_kind() != expected_op
        || stage_output.output_form() != ctx.expected_output_form
    {
        return make_unresolvable_entry(
            stage_key,
            previous,
            reclaimed,
            ResolutionStageUnresolvableCause::UnexpectedStageOutputForm {
                expected_form: ctx.expected_output_form,
                actual_form: stage_output.output_form(),
            },
            observed_base,
            ctx.reconciled_at_unix_millis,
        );
    }

    let issued_at = resumed.stage_key.issued_at_unix_millis();
    if ctx.reconciled_at_unix_millis < issued_at {
        return make_unresolvable_entry(
            stage_key,
            previous,
            reclaimed,
            ResolutionStageUnresolvableCause::TimestampPrecedesKeyIssue {
                issued_at_unix_millis: issued_at,
                reconciled_at_unix_millis: ctx.reconciled_at_unix_millis,
            },
            observed_base,
            ctx.reconciled_at_unix_millis,
        );
    }

    let settled_slot = match verify_and_encode_stage_output(ctx.expected_output_form, &stage_output)
    {
        Ok(slot) => slot,
        Err(cause) => {
            return make_unresolvable_entry(
                stage_key,
                previous,
                reclaimed,
                cause,
                observed_base,
                ctx.reconciled_at_unix_millis,
            );
        }
    };

    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: ctx.params.outcome_record_version,
            fencing_token: resumed.active_fencing_token,
            settled_at_unix_millis: ctx.reconciled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![settled_slot],
            },
        }) {
            Ok(env) => env,
            Err(err) => {
                return make_unresolvable_entry(
                    stage_key,
                    previous,
                    reclaimed,
                    ResolutionStageUnresolvableCause::IdempotencyPrimitive(err),
                    observed_base,
                    ctx.reconciled_at_unix_millis,
                );
            }
        };

    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx
                .params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: resumed.stage_key,
            input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed.recorded_deduplication,
            envelope,
            output_slot_declarations: vec![ctx.slot_zero_declaration],
        }) {
            Ok(record) => record,
            Err(err) => {
                return make_unresolvable_entry(
                    stage_key,
                    previous,
                    reclaimed,
                    ResolutionStageUnresolvableCause::IdempotencyStoreDeclaration(err),
                    observed_base,
                    ctx.reconciled_at_unix_millis,
                );
            }
        };

    let scope_kind = stage_key.scope_kind();
    let store_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: ctx.run_key,
            call_started_at_unix_millis: ctx.reconciled_at_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind,
            record_version: ctx.params.outcome_record_version,
            outcome_form: ctx.params.expected_outcome_form.clone(),
            observed_fact_kind: None,
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind,
                record_version: ctx.params.outcome_record_version,
                outcome_form: ctx.params.expected_outcome_form.clone(),
                observed_fact_kind: None,
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: resumed.active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };

    match call_idempotency_store(
        &ctx.deps.idempotency_store_deps,
        ctx.params.idempotency_store_params.clone(),
        store_payload,
    )
    .await
    {
        Ok(store_output) => match expect_stage_outcome_settled(store_output) {
            Ok(settled_resp) => {
                let observed_at = observed_base.max(settled_resp.settled_at_unix_millis);
                let outcome = ResolutionStageReconcileOutcome::SettledOutput(Box::new(
                    ReconciledSettledOutput {
                        previous_lapsed_token: resumed.previous_lapsed_token,
                        settled_fencing_token: settled_resp.settled_fencing_token,
                        settled_at_unix_millis: settled_resp.settled_at_unix_millis,
                        retention_expires_at_unix_millis: settled_resp
                            .retention_expires_at_unix_millis,
                        stage_output,
                    },
                ));
                emit_entry_outcome_event(
                    stage_key,
                    outcome.outcome_kind(),
                    observed_at.saturating_sub(ctx.reconciled_at_unix_millis),
                );
                SingleRecordResult {
                    entry: ResolutionStageReconcileEntry { stage_key, outcome },
                    observed_at_unix_millis: observed_at,
                }
            }
            Err(cause) => make_unresolvable_entry(
                stage_key,
                previous,
                reclaimed,
                cause,
                observed_base,
                ctx.reconciled_at_unix_millis,
            ),
        },
        Err(store_error) => make_unresolvable_entry(
            stage_key,
            previous,
            reclaimed,
            ResolutionStageUnresolvableCause::IdempotencyStore(Box::new(store_error)),
            observed_base,
            ctx.reconciled_at_unix_millis,
        ),
    }
}

pub(super) async fn settle_observed_failure(
    ctx: &ReconcileRunContext<'_>,
    stage_key: ExecutionStageIdempotencyKey,
    resumed: ResumedInFlightStage,
    stage_error: ResolutionStageError,
    observation: ObservedServiceSettlement,
) -> SingleRecordResult {
    let observed_base = ctx
        .reconciled_at_unix_millis
        .max(resumed.granted_at_unix_millis);
    let previous = Some(resumed.previous_lapsed_token);
    let reclaimed = Some(resumed.active_fencing_token);

    let issued_at = resumed.stage_key.issued_at_unix_millis();
    if ctx.reconciled_at_unix_millis < issued_at {
        return make_unresolvable_entry(
            stage_key,
            previous,
            reclaimed,
            ResolutionStageUnresolvableCause::TimestampPrecedesKeyIssue {
                issued_at_unix_millis: issued_at,
                reconciled_at_unix_millis: ctx.reconciled_at_unix_millis,
            },
            observed_base,
            ctx.reconciled_at_unix_millis,
        );
    }

    let obs_ts = observation.observed_at_unix_millis();
    if ctx.reconciled_at_unix_millis < obs_ts {
        return make_unresolvable_entry(
            stage_key,
            previous,
            reclaimed,
            ResolutionStageUnresolvableCause::TimestampPrecedesObservation {
                observed_at_unix_millis: obs_ts,
                reconciled_at_unix_millis: ctx.reconciled_at_unix_millis,
            },
            observed_base,
            ctx.reconciled_at_unix_millis,
        );
    }

    let observed_fact_kind = observation.fact_kind();
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: ctx.params.outcome_record_version,
            fencing_token: resumed.active_fencing_token,
            settled_at_unix_millis: ctx.reconciled_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(observation),
        }) {
            Ok(env) => env,
            Err(err) => {
                return make_unresolvable_entry(
                    stage_key,
                    previous,
                    reclaimed,
                    ResolutionStageUnresolvableCause::IdempotencyPrimitive(err),
                    observed_base,
                    ctx.reconciled_at_unix_millis,
                );
            }
        };

    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx
                .params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: resumed.stage_key,
            input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
            deduplication_identity: resumed.recorded_deduplication,
            envelope,
            output_slot_declarations: Vec::new(),
        }) {
            Ok(record) => record,
            Err(err) => {
                return make_unresolvable_entry(
                    stage_key,
                    previous,
                    reclaimed,
                    ResolutionStageUnresolvableCause::IdempotencyStoreDeclaration(err),
                    observed_base,
                    ctx.reconciled_at_unix_millis,
                );
            }
        };

    let observed_outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: ctx.params.expected_outcome_form.minimum_record_version(),
            allowed_fact_kind: Some(observed_fact_kind),
        },
    );
    let scope_kind = stage_key.scope_kind();
    let store_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: ctx.run_key,
            call_started_at_unix_millis: ctx.reconciled_at_unix_millis,
        },
        operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind,
            record_version: ctx.params.outcome_record_version,
            outcome_form: observed_outcome_form.clone(),
            observed_fact_kind: Some(observed_fact_kind),
        },
        store_payload: IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind,
                record_version: ctx.params.outcome_record_version,
                outcome_form: observed_outcome_form,
                observed_fact_kind: Some(observed_fact_kind),
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: resumed.active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };

    match call_idempotency_store(
        &ctx.deps.idempotency_store_deps,
        ctx.params.idempotency_store_params.clone(),
        store_payload,
    )
    .await
    {
        Ok(store_output) => match expect_stage_outcome_settled(store_output) {
            Ok(settled_resp) => {
                let observed_at = observed_base.max(settled_resp.settled_at_unix_millis);
                let outcome = ResolutionStageReconcileOutcome::SettledObservedFailure(Box::new(
                    ReconciledObservedFailure {
                        previous_lapsed_token: resumed.previous_lapsed_token,
                        settled_fencing_token: settled_resp.settled_fencing_token,
                        observed_fact_kind,
                        settled_at_unix_millis: settled_resp.settled_at_unix_millis,
                        retention_expires_at_unix_millis: settled_resp
                            .retention_expires_at_unix_millis,
                        stage_error: Box::new(stage_error),
                        released_unconsumed_inputs: settled_resp.released_unconsumed_inputs,
                    },
                ));
                emit_entry_outcome_event(
                    stage_key,
                    outcome.outcome_kind(),
                    observed_at.saturating_sub(ctx.reconciled_at_unix_millis),
                );
                SingleRecordResult {
                    entry: ResolutionStageReconcileEntry { stage_key, outcome },
                    observed_at_unix_millis: observed_at,
                }
            }
            Err(cause) => make_unresolvable_entry(
                stage_key,
                previous,
                reclaimed,
                cause,
                observed_base,
                ctx.reconciled_at_unix_millis,
            ),
        },
        Err(store_error) => make_unresolvable_entry(
            stage_key,
            previous,
            reclaimed,
            ResolutionStageUnresolvableCause::IdempotencyStore(Box::new(store_error)),
            observed_base,
            ctx.reconciled_at_unix_millis,
        ),
    }
}
