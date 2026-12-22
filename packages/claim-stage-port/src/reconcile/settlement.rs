//! Fenced data-only settlement helpers and structured outcome `tracing` events for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementOutcome, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, ObservedSettlementOutcomeFormParams,
    ServiceDeduplicationIdentity,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, SettleStageOutcomeRequest,
};

use crate::acceptance::ClaimStageOutputForms;
use crate::port::ClaimStageOutput;

use super::encoding::{
    DerivedExpectedOutcomeForm, encode_claim_stage_output_for_settlement,
    expect_stage_outcome_settled, output_settled_at_unix_millis,
};
use super::interface::{
    ClaimStageReconcileDeps, ClaimStageReconcileOutcome, ClaimStageReconcileParams,
    ClaimStageReconcilePayload, ClaimStageReconcileReturn, SettledClaimOutputReconciliation,
    SettledClaimRefusalReconciliation,
};
use super::interface_error::ClaimStageReconcileError;
use super::interface_identifiers::ClaimStageReconcileOutcomeKind;

/// Narrowed source of a verified [`ClaimStageOutput`] handed into [`settle_verified_output`], making non-output outcome arms unrepresentable at compile time.
#[derive(Clone, Copy)]
pub(super) enum SettledOutputSource {
    Observed,
    Reexecuted,
}

impl SettledOutputSource {
    const fn outcome_kind(self) -> ClaimStageReconcileOutcomeKind {
        match self {
            Self::Observed => ClaimStageReconcileOutcomeKind::ObservedOutput,
            Self::Reexecuted => ClaimStageReconcileOutcomeKind::ReexecutedOutput,
        }
    }
}

pub(super) struct SettleOutputContext<'a> {
    pub(super) deps: &'a ClaimStageReconcileDeps,
    pub(super) params: &'a ClaimStageReconcileParams,
    pub(super) payload: &'a ClaimStageReconcilePayload,
    pub(super) admitted_output_forms: &'a ClaimStageOutputForms,
    pub(super) derived_outcome_form: &'a DerivedExpectedOutcomeForm,
    pub(super) stage_key_widened: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: ServiceDeduplicationIdentity,
    pub(super) output_source: SettledOutputSource,
}

pub(super) struct SettleRefusalContext<'a> {
    pub(super) deps: &'a ClaimStageReconcileDeps,
    pub(super) params: &'a ClaimStageReconcileParams,
    pub(super) payload: &'a ClaimStageReconcilePayload,
    pub(super) admitted_output_forms: &'a ClaimStageOutputForms,
    pub(super) stage_key_widened: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: ServiceDeduplicationIdentity,
}

pub(super) fn emit_ok_outcome(kind: ClaimStageReconcileOutcomeKind, duration_millis: u64) {
    tracing::info!(
        outcome = kind.name(),
        duration_millis = duration_millis,
        "claim_stage_reconcile completed"
    );
}

fn emit_err_outcome(error: &ClaimStageReconcileError, duration_millis: u64) {
    tracing::warn!(
        disposition = error.disposition().name(),
        requires_operator_escalation = error.requires_operator_escalation(),
        refusal_detail = %error,
        duration_millis = duration_millis,
        "claim_stage_reconcile failed"
    );
}

pub(super) fn fail_with_event(
    error: ClaimStageReconcileError,
    duration_millis: u64,
) -> ClaimStageReconcileReturn {
    emit_err_outcome(&error, duration_millis);
    Err(error)
}

pub(super) async fn settle_verified_output(
    ctx: SettleOutputContext<'_>,
    output: ClaimStageOutput,
) -> ClaimStageReconcileReturn {
    let stage_key = ctx.payload.stage_key;
    let operation = ctx.admitted_output_forms.operation;
    let actual_slots = output.output_slot_forms();
    if output.operation() != operation || actual_slots != ctx.admitted_output_forms.output_slots {
        return fail_with_event(
            ClaimStageReconcileError::ObservedOutputFormMismatch {
                stage_key: Box::new(stage_key),
                expected_operation: operation,
                actual_operation: output.operation(),
                expected_slots: ctx.admitted_output_forms.output_slots.clone(),
                actual_slots,
            },
            0_u64,
        );
    }
    let settled_at_unix_millis = output_settled_at_unix_millis(&output);
    let issued_at_unix_millis = stage_key.issued_at_unix_millis();
    if settled_at_unix_millis < issued_at_unix_millis {
        return fail_with_event(
            ClaimStageReconcileError::SettlementBeforeStageKey {
                stage_key: Box::new(stage_key),
                issued_at_unix_millis,
                settled_at_unix_millis,
            },
            0_u64,
        );
    }
    let encoded = match encode_claim_stage_output_for_settlement(stage_key, &output) {
        Ok(encoded) => encoded,
        Err(err) => return fail_with_event(err, 0_u64),
    };
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: ctx.admitted_output_forms.outcome_record_version,
            fencing_token: ctx.active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: encoded.settled_slots,
            },
        }) {
            Ok(env) => env,
            Err(_) => {
                return fail_with_event(
                    ClaimStageReconcileError::ObservedOutputEncodingInvalid {
                        stage_key: Box::new(stage_key),
                        operation,
                    },
                    0_u64,
                );
            }
        };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_params.plan_params.namespace().clone(),
            stage_key: ctx.stage_key_widened,
            input_fingerprint: ctx.recorded_fingerprint,
            deduplication_identity: Some(ctx.recorded_deduplication),
            envelope,
            output_slot_declarations: ctx.derived_outcome_form.declarations.clone(),
        }) {
            Ok(rec) => rec,
            Err(_) => {
                return fail_with_event(
                    ClaimStageReconcileError::ObservedOutputEncodingInvalid {
                        stage_key: Box::new(stage_key),
                        operation,
                    },
                    0_u64,
                );
            }
        };
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.stage_key_widened.scope_kind(),
        record_version: ctx.admitted_output_forms.outcome_record_version,
        outcome_form: ctx.derived_outcome_form.record_form.clone(),
        observed_fact_kind: None,
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: ctx.payload.run_key,
            call_started_at_unix_millis: ctx.payload.reconcile_started_at_unix_millis,
        },
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form: settle_input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: ctx.active_fencing_token,
                outcome_record,
                single_use_output_custody: encoded.single_use_output_custody,
            })),
        },
    };
    let store_output = match call_idempotency_store(
        &ctx.deps.idempotency_store,
        ctx.params.store_params.clone(),
        settle_payload,
    )
    .await
    {
        Ok(out) => out,
        Err(store_error) => {
            return fail_with_event(
                ClaimStageReconcileError::IdempotencyStore(Box::new(store_error)),
                0_u64,
            );
        }
    };
    let settled_response = match expect_stage_outcome_settled(store_output) {
        Ok(resp) => resp,
        Err(err) => return fail_with_event(err, 0_u64),
    };
    tracing::info!(
        setting = "timing_policy.retention_duration_millis",
        retention_duration_millis = ctx
            .params
            .store_params
            .plan_params
            .timing_policy()
            .retention_duration_millis(),
        retention_expires_at_unix_millis = settled_response.retention_expires_at_unix_millis,
        "claim_stage_reconcile persisted settled output"
    );
    let duration_millis = settled_response
        .settled_at_unix_millis
        .saturating_sub(ctx.payload.reconcile_started_at_unix_millis);
    emit_ok_outcome(ctx.output_source.outcome_kind(), duration_millis);
    let reconciliation = Box::new(SettledClaimOutputReconciliation {
        stage_key,
        operation,
        active_fencing_token: ctx.active_fencing_token,
        settled_response,
        output,
    });
    match ctx.output_source {
        SettledOutputSource::Observed => {
            Ok(ClaimStageReconcileOutcome::ObservedOutput(reconciliation))
        }
        SettledOutputSource::Reexecuted => {
            Ok(ClaimStageReconcileOutcome::ReexecutedOutput(reconciliation))
        }
    }
}

pub(super) async fn settle_verified_refusal(
    ctx: SettleRefusalContext<'_>,
    observed_outcome: ObservedSettlementOutcome,
) -> ClaimStageReconcileReturn {
    let stage_key = ctx.payload.stage_key;
    let operation = ctx.admitted_output_forms.operation;
    if observed_outcome.record_version() < ctx.admitted_output_forms.outcome_record_version {
        return fail_with_event(
            ClaimStageReconcileError::ObservedVersionDowngraded {
                stage_key: Box::new(stage_key),
                expected_minimum: ctx.admitted_output_forms.outcome_record_version,
                actual_version: observed_outcome.record_version(),
            },
            0_u64,
        );
    }
    let settled_at_unix_millis = observed_outcome.settled_at_unix_millis();
    let issued_at_unix_millis = stage_key.issued_at_unix_millis();
    if settled_at_unix_millis < issued_at_unix_millis {
        return fail_with_event(
            ClaimStageReconcileError::SettlementBeforeStageKey {
                stage_key: Box::new(stage_key),
                issued_at_unix_millis,
                settled_at_unix_millis,
            },
            0_u64,
        );
    }
    let fact_kind = observed_outcome.observation().fact_kind();
    let record_version = observed_outcome.record_version();
    let envelope =
        match SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version,
            fencing_token: ctx.active_fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::ObservedSettlement(
                observed_outcome.observation().clone(),
            ),
        }) {
            Ok(env) => env,
            Err(_) => {
                return fail_with_event(
                    ClaimStageReconcileError::ObservedOutputEncodingInvalid {
                        stage_key: Box::new(stage_key),
                        operation,
                    },
                    0_u64,
                );
            }
        };
    let outcome_record =
        match IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.params.store_params.plan_params.namespace().clone(),
            stage_key: ctx.stage_key_widened,
            input_fingerprint: ctx.recorded_fingerprint,
            deduplication_identity: Some(ctx.recorded_deduplication),
            envelope,
            output_slot_declarations: Vec::new(),
        }) {
            Ok(rec) => rec,
            Err(_) => {
                return fail_with_event(
                    ClaimStageReconcileError::ObservedOutputEncodingInvalid {
                        stage_key: Box::new(stage_key),
                        operation,
                    },
                    0_u64,
                );
            }
        };
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.stage_key_widened.scope_kind(),
        record_version,
        outcome_form: observed_form,
        observed_fact_kind: Some(fact_kind),
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: ctx.payload.run_key,
            call_started_at_unix_millis: ctx.payload.reconcile_started_at_unix_millis,
        },
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form: settle_input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: ctx.active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let store_output = match call_idempotency_store(
        &ctx.deps.idempotency_store,
        ctx.params.store_params.clone(),
        settle_payload,
    )
    .await
    {
        Ok(out) => out,
        Err(store_error) => {
            return fail_with_event(
                ClaimStageReconcileError::IdempotencyStore(Box::new(store_error)),
                0_u64,
            );
        }
    };
    let settled_response = match expect_stage_outcome_settled(store_output) {
        Ok(resp) => resp,
        Err(err) => return fail_with_event(err, 0_u64),
    };
    tracing::info!(
        setting = "timing_policy.retention_duration_millis",
        retention_duration_millis = ctx
            .params
            .store_params
            .plan_params
            .timing_policy()
            .retention_duration_millis(),
        retention_expires_at_unix_millis = settled_response.retention_expires_at_unix_millis,
        observed_fact_kind = fact_kind.name(),
        "claim_stage_reconcile persisted observed refusal"
    );
    let duration_millis = settled_response
        .settled_at_unix_millis
        .saturating_sub(ctx.payload.reconcile_started_at_unix_millis);
    emit_ok_outcome(
        ClaimStageReconcileOutcomeKind::ObservedRefusal,
        duration_millis,
    );
    Ok(ClaimStageReconcileOutcome::ObservedRefusal(Box::new(
        SettledClaimRefusalReconciliation {
            stage_key,
            operation,
            active_fencing_token: ctx.active_fencing_token,
            observed_outcome,
            settled_response,
        },
    )))
}
