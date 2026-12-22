//! Observed output settlement, observed definitive refusal settlement, key-only `invoke(ResumeByKey)` re-execution, and secret-free operator-escalation assembly for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, ObservedSettlementOutcome,
    StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, ObservedSettlementOutcomeRecordConstructorParams,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity, SingleUseCustodySlot,
};
use idempotency_store_port::error::DeduplicationDescriptorSummary;
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, SettleStageOutcomeRequest,
    StageOutcomeSettledResponse,
};

use crate::error::{PublishStageError, PublishStageFailedCapability};
use crate::port::{
    PublishInvocationEnvelope, PublishStageOutput, PublishStagePayload, PublishStagePortParams,
};

use super::interface::{
    PublishStageEscalationReason, PublishStageEscalationReport, PublishStageObservedOutputSettled,
    PublishStageObservedRefusalSettled, PublishStageReconcileDeps, PublishStageReconcileMember,
    PublishStageReconcileOutcome, PublishStageReconcileParams, PublishStageReconcilePayload,
    PublishStageReconcileProtocolError, PublishStageReconciledOutputPayload,
    PublishStageReexecutedAndSettled, PublishStageReexecutionTrigger, ReconcileStepOutcome,
    SplitSettlementOutput,
};
use super::telemetry::emit_lease_policy_event;
use super::validation::{
    OutputRecordValidationContext, expect_settled_output, extract_output_envelope,
    map_settle_store_error, protocol_post_effect_error, split_output_for_settlement,
    validate_output_envelope_and_build_record,
};

pub(super) struct ReclaimedMetadata {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) previous_lapsed_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
}

pub(super) struct ReconcileContext<'a> {
    pub(super) deps: &'a PublishStageReconcileDeps,
    pub(super) member: &'a PublishStageReconcileMember,
    pub(super) params: PublishStageReconcileParams,
    pub(super) payload: PublishStageReconcilePayload,
    pub(super) expected_output_slot: OutcomeOutputSlotDeclaration,
    pub(super) expected_output_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) reclaimed: ReclaimedMetadata,
}

struct CommitOutcomeParams<'a> {
    deps: &'a PublishStageReconcileDeps,
    params: &'a PublishStageReconcileParams,
    execution_context: IdempotencyCallExecutionContext,
    stage_key: StageIdempotencyKey,
    active_fencing_token: FencingToken,
    outcome_record: IdempotencyOutcomeRecord,
    outcome_form: IdempotencyOutcomeRecordForm,
    observed_fact_kind: Option<ObservedSettlementFactKind>,
    single_use_output_custody: Vec<SingleUseCustodySlot>,
}

async fn commit_settled_outcome(
    commit: CommitOutcomeParams<'_>,
) -> Result<StageOutcomeSettledResponse, PublishStageError> {
    let operation = commit.params.plan_params.operation();
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: commit.stage_key.scope_kind(),
        record_version: commit.outcome_record.record_version(),
        outcome_form: commit.outcome_form,
        observed_fact_kind: commit.observed_fact_kind,
    };
    let input_form = settle_slots.to_input_form();
    let store_payload = IdempotencyStoreCallPayload {
        execution_context: commit.execution_context,
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: commit.active_fencing_token,
                outcome_record: commit.outcome_record,
                single_use_output_custody: commit.single_use_output_custody,
            })),
        },
    };
    let store_output = call_idempotency_store(
        &commit.deps.store_deps,
        commit.params.store_params.clone(),
        store_payload,
    )
    .await
    .map_err(|store_err| map_settle_store_error(store_err, operation))?;
    expect_settled_output(store_output, operation)
}

pub(super) async fn settle_observed_output(
    ctx: ReconcileContext<'_>,
    output: PublishStageOutput,
) -> ReconcileStepOutcome {
    let operation = ctx.params.plan_params.operation();
    let granted_ts = Some(ctx.reclaimed.granted_at_unix_millis);
    if output.operation() != operation {
        return ReconcileStepOutcome {
            result: Err(protocol_post_effect_error(
                operation,
                PublishStageFailedCapability::ReceiptValidation,
                PublishStageReconcileProtocolError::OutputOperationMismatch {
                    expected_operation: operation,
                    actual_operation: output.operation(),
                },
            )),
            exit_timestamp_unix_millis: granted_ts,
        };
    }
    let Some(envelope) = extract_output_envelope(&output).cloned() else {
        return ReconcileStepOutcome {
            result: Err(protocol_post_effect_error(
                operation,
                PublishStageFailedCapability::IdempotencyCustody,
                PublishStageReconcileProtocolError::MissingSettlementOutcomeEnvelope { operation },
            )),
            exit_timestamp_unix_millis: granted_ts,
        };
    };
    let validation_ctx = OutputRecordValidationContext {
        operation,
        namespace: ctx.params.store_params.plan_params.namespace(),
        stage_key: ctx.reclaimed.stage_key,
        active_fencing_token: ctx.reclaimed.active_fencing_token,
        recorded_fingerprint: ctx.reclaimed.recorded_fingerprint,
        recorded_deduplication: &ctx.reclaimed.recorded_deduplication,
        expected_output_slot: ctx.expected_output_slot,
        expected_output_outcome_form: &ctx.expected_output_outcome_form,
    };
    let outcome_record = match validate_output_envelope_and_build_record(envelope, &validation_ctx)
    {
        Ok(record) => record,
        Err(err) => {
            return ReconcileStepOutcome {
                result: Err(err),
                exit_timestamp_unix_millis: granted_ts,
            };
        }
    };
    let SplitSettlementOutput {
        payload: settled_output,
        single_use_output_custody,
    } = split_output_for_settlement(output);
    let settled_response = match commit_settled_outcome(CommitOutcomeParams {
        deps: ctx.deps,
        params: &ctx.params,
        execution_context: ctx.payload.execution_context,
        stage_key: ctx.reclaimed.stage_key,
        active_fencing_token: ctx.reclaimed.active_fencing_token,
        outcome_record,
        outcome_form: ctx.expected_output_outcome_form,
        observed_fact_kind: None,
        single_use_output_custody,
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            return ReconcileStepOutcome {
                result: Err(err),
                exit_timestamp_unix_millis: granted_ts,
            };
        }
    };
    let settled_ts = Some(settled_response.settled_at_unix_millis);
    ReconcileStepOutcome {
        result: Ok(PublishStageReconcileOutcome::ObservedOutputSettled(
            Box::new(PublishStageObservedOutputSettled {
                stage_key: ctx.payload.idempotency_key,
                reclaimed_fencing_token: ctx.reclaimed.active_fencing_token,
                previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
                settled_output,
                settled_response,
            }),
        )),
        exit_timestamp_unix_millis: settled_ts,
    }
}

pub(super) async fn settle_observed_definitive_refusal(
    ctx: ReconcileContext<'_>,
    observed_outcome: ObservedSettlementOutcome,
) -> ReconcileStepOutcome {
    let operation = ctx.params.plan_params.operation();
    let granted_ts = Some(ctx.reclaimed.granted_at_unix_millis);
    if observed_outcome.fencing_token() != ctx.reclaimed.active_fencing_token {
        return ReconcileStepOutcome {
            result: Err(protocol_post_effect_error(
                operation,
                PublishStageFailedCapability::IdempotencyCustody,
                PublishStageReconcileProtocolError::SettlementEnvelopeFencingMismatch {
                    expected_token: ctx.reclaimed.active_fencing_token,
                    actual_token: observed_outcome.fencing_token(),
                },
            )),
            exit_timestamp_unix_millis: granted_ts,
        };
    }
    let observed_record = match ObservedSettlementOutcomeRecord::try_new(
        ObservedSettlementOutcomeRecordConstructorParams {
            namespace: ctx.params.store_params.plan_params.namespace().clone(),
            stage_key: ctx.reclaimed.stage_key,
            input_fingerprint: ctx.reclaimed.recorded_fingerprint,
            deduplication_identity: ctx.reclaimed.recorded_deduplication.clone(),
            record_version: observed_outcome.record_version(),
            fencing_token: observed_outcome.fencing_token(),
            settled_at_unix_millis: observed_outcome.settled_at_unix_millis(),
            observed_settlement: observed_outcome.observation().clone(),
        },
    ) {
        Ok(record) => record,
        Err(decl_err) => {
            return ReconcileStepOutcome {
                result: Err(protocol_post_effect_error(
                    operation,
                    PublishStageFailedCapability::IdempotencyCustody,
                    PublishStageReconcileProtocolError::InvalidOutcomeRecord(decl_err),
                )),
                exit_timestamp_unix_millis: granted_ts,
            };
        }
    };
    let fact_kind = observed_outcome.observation().fact_kind();
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: observed_record.record_version(),
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let settled_response = match commit_settled_outcome(CommitOutcomeParams {
        deps: ctx.deps,
        params: &ctx.params,
        execution_context: ctx.payload.execution_context,
        stage_key: ctx.reclaimed.stage_key,
        active_fencing_token: ctx.reclaimed.active_fencing_token,
        outcome_record: observed_record.into_record(),
        outcome_form,
        observed_fact_kind: Some(fact_kind),
        single_use_output_custody: Vec::new(),
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            return ReconcileStepOutcome {
                result: Err(err),
                exit_timestamp_unix_millis: granted_ts,
            };
        }
    };
    let settled_ts = Some(settled_response.settled_at_unix_millis);
    ReconcileStepOutcome {
        result: Ok(
            PublishStageReconcileOutcome::ObservedDefinitiveRefusalSettled(Box::new(
                PublishStageObservedRefusalSettled {
                    stage_key: ctx.payload.idempotency_key,
                    reclaimed_fencing_token: ctx.reclaimed.active_fencing_token,
                    previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
                    observed_outcome,
                    settled_response,
                },
            )),
        ),
        exit_timestamp_unix_millis: settled_ts,
    }
}

pub(super) async fn reexecute_and_settle(
    ctx: ReconcileContext<'_>,
    trigger: PublishStageReexecutionTrigger,
) -> ReconcileStepOutcome {
    let operation = ctx.params.plan_params.operation();
    let granted_ts = Some(ctx.reclaimed.granted_at_unix_millis);
    let lease_duration_millis = ctx
        .params
        .store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    emit_lease_policy_event(lease_duration_millis, trigger.name());
    let invoke_payload = PublishStagePayload {
        idempotency_key: ctx.payload.idempotency_key,
        fencing_token: Some(ctx.reclaimed.active_fencing_token),
        envelope: PublishInvocationEnvelope::ResumeByKey,
    };
    let output = match ctx
        .member
        .port
        .invoke(
            PublishStagePortParams {
                plan_params: ctx.params.plan_params,
            },
            invoke_payload,
        )
        .await
    {
        Ok(output) => output,
        Err(invoke_err) => {
            return ReconcileStepOutcome {
                result: Err(invoke_err),
                exit_timestamp_unix_millis: granted_ts,
            };
        }
    };
    if output.operation() != operation {
        return ReconcileStepOutcome {
            result: Err(protocol_post_effect_error(
                operation,
                PublishStageFailedCapability::ReceiptValidation,
                PublishStageReconcileProtocolError::OutputOperationMismatch {
                    expected_operation: operation,
                    actual_operation: output.operation(),
                },
            )),
            exit_timestamp_unix_millis: granted_ts,
        };
    }
    let Some(envelope) = extract_output_envelope(&output).cloned() else {
        return ReconcileStepOutcome {
            result: Ok(PublishStageReconcileOutcome::ReexecutedAndSettled(
                Box::new(PublishStageReexecutedAndSettled {
                    stage_key: ctx.payload.idempotency_key,
                    reclaimed_fencing_token: ctx.reclaimed.active_fencing_token,
                    previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
                    trigger,
                    reexecuted_output: PublishStageReconciledOutputPayload::Complete(Box::new(
                        output,
                    )),
                    settled_response: None,
                }),
            )),
            exit_timestamp_unix_millis: granted_ts,
        };
    };
    let validation_ctx = OutputRecordValidationContext {
        operation,
        namespace: ctx.params.store_params.plan_params.namespace(),
        stage_key: ctx.reclaimed.stage_key,
        active_fencing_token: ctx.reclaimed.active_fencing_token,
        recorded_fingerprint: ctx.reclaimed.recorded_fingerprint,
        recorded_deduplication: &ctx.reclaimed.recorded_deduplication,
        expected_output_slot: ctx.expected_output_slot,
        expected_output_outcome_form: &ctx.expected_output_outcome_form,
    };
    let outcome_record = match validate_output_envelope_and_build_record(envelope, &validation_ctx)
    {
        Ok(record) => record,
        Err(err) => {
            return ReconcileStepOutcome {
                result: Err(err),
                exit_timestamp_unix_millis: granted_ts,
            };
        }
    };
    let SplitSettlementOutput {
        payload: reexecuted_output,
        single_use_output_custody,
    } = split_output_for_settlement(output);
    let settled_response = match commit_settled_outcome(CommitOutcomeParams {
        deps: ctx.deps,
        params: &ctx.params,
        execution_context: ctx.payload.execution_context,
        stage_key: ctx.reclaimed.stage_key,
        active_fencing_token: ctx.reclaimed.active_fencing_token,
        outcome_record,
        outcome_form: ctx.expected_output_outcome_form,
        observed_fact_kind: None,
        single_use_output_custody,
    })
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            return ReconcileStepOutcome {
                result: Err(err),
                exit_timestamp_unix_millis: granted_ts,
            };
        }
    };
    let settled_ts = Some(settled_response.settled_at_unix_millis);
    ReconcileStepOutcome {
        result: Ok(PublishStageReconcileOutcome::ReexecutedAndSettled(
            Box::new(PublishStageReexecutedAndSettled {
                stage_key: ctx.payload.idempotency_key,
                reclaimed_fencing_token: ctx.reclaimed.active_fencing_token,
                previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
                trigger,
                reexecuted_output,
                settled_response: Some(settled_response),
            }),
        )),
        exit_timestamp_unix_millis: settled_ts,
    }
}

pub(super) fn build_operator_escalation(ctx: ReconcileContext<'_>) -> ReconcileStepOutcome {
    let lease_duration_millis = ctx
        .params
        .store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    emit_lease_policy_event(lease_duration_millis, "requires_operator_escalation");
    let recorded_deduplication_summary = ctx
        .reclaimed
        .recorded_deduplication
        .as_ref()
        .map(DeduplicationDescriptorSummary::from_identity);
    let report = PublishStageEscalationReport {
        stage_key: ctx.payload.idempotency_key,
        operation: ctx.params.plan_params.operation(),
        member_identifier: ctx.params.identifier,
        finality_mode: ctx.params.plan_params.finality_mode(),
        reclaimed_fencing_token: ctx.reclaimed.active_fencing_token,
        previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
        recorded_input_fingerprint: ctx.reclaimed.recorded_fingerprint,
        recorded_deduplication_summary,
        reason: PublishStageEscalationReason::UnqueryableWithoutCrashRepetitionAdmission,
    };
    ReconcileStepOutcome {
        result: Ok(PublishStageReconcileOutcome::RequiresOperatorEscalation(
            Box::new(report),
        )),
        exit_timestamp_unix_millis: Some(ctx.reclaimed.granted_at_unix_millis),
    }
}
