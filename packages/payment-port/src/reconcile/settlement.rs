//! Observed-failure settlement, `IPaymentPort::invoke(ResumeByKey)` execution, and escalation assembly helpers for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, SettleStageOutcomeRequest,
};

use crate::acceptance::PaymentAcceptedForms;
use crate::declaration::{
    PaymentCallEnvelope, PaymentCallPayload, PaymentExecutionContext, PaymentLockLifecycleState,
    PaymentLockStatusSnapshot, PaymentOperationKind, PaymentResumeByKeyRequest,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::PaymentPortParams;

use super::interface::{
    PaymentReconcileDeps, PaymentReconcileError, PaymentReconcileEscalation,
    PaymentReconcileEscalationReason, PaymentReconcileObservedFailure, PaymentReconcileOutcome,
    PaymentReconcileParams, PaymentReconcilePayload, PaymentReconcileRegisteredMember,
    PaymentReconcileReturn, PaymentReconcileSettledOutput,
};
use super::validation::{
    SettlementRecordValidationParams, emit_call_deadline_event, emit_max_expiry_window_event,
    emit_success_outcome_event, expect_stage_outcome_settled, extract_released_unconsumed_inputs,
    validate_settlement_output_and_build_record,
};

pub(super) struct ReclaimedLeaseContext {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) previous_lapsed_token: FencingToken,
    pub(super) granted_at_unix_millis: u64,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
}

pub(super) struct InvokeAndSettleParams<'a> {
    pub(super) deps: &'a PaymentReconcileDeps,
    pub(super) member: &'a PaymentReconcileRegisteredMember,
    pub(super) params: PaymentReconcileParams,
    pub(super) payload: PaymentReconcilePayload,
    pub(super) accepted_forms: PaymentAcceptedForms,
    pub(super) expected_output_slots: Vec<OutcomeOutputSlotDeclaration>,
    pub(super) reclaimed: ReclaimedLeaseContext,
    pub(super) snapshot: PaymentLockStatusSnapshot,
    pub(super) resumed_from_existing_external_state: bool,
    pub(super) lapsed_refund_duration_seconds: Option<u64>,
}

pub(super) fn synthesize_data_only_observation(
    operation_kind: PaymentOperationKind,
    lifecycle_state: PaymentLockLifecycleState,
    fact_kind: ObservedSettlementFactKind,
    observed_at_unix_millis: u64,
) -> Result<ObservedServiceSettlement, PaymentReconcileError> {
    ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind,
        observed_at_unix_millis,
        observed_fact_bytes: vec![operation_kind.wire_code(), lifecycle_state.wire_code()],
    })
    .map_err(PaymentReconcileError::IdempotencyPrimitive)
}

pub(super) async fn settle_observed_failure(
    deps: &PaymentReconcileDeps,
    params: &PaymentReconcileParams,
    payload: PaymentReconcilePayload,
    reclaimed: &ReclaimedLeaseContext,
    snapshot: PaymentLockStatusSnapshot,
    observation: ObservedServiceSettlement,
    settled_at_unix_millis: u64,
) -> PaymentReconcileReturn {
    let fact_kind = observation.fact_kind();
    let record_version = params.payment_plan_params.outcome_record_version;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version,
        fencing_token: reclaimed.active_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observation),
    })
    .map_err(PaymentReconcileError::IdempotencyPrimitive)?;
    let observed_settlement = match envelope.clone().into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(narrowed) => narrowed,
        SettlementOutcomeNarrowing::OutputProducts(_) => {
            return Err(PaymentReconcileError::NonConformantSettlementOutput {
                lock_id: payload.lock_id,
                rejected_slot: PaymentReceiptSlot::OutcomeEnvelope,
            });
        }
    };
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key: reclaimed.stage_key,
            input_fingerprint: reclaimed.recorded_fingerprint,
            deduplication_identity: reclaimed.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .map_err(PaymentReconcileError::IdempotencyDeclaration)?;
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: reclaimed.stage_key.scope_kind(),
        record_version,
        outcome_form: observed_form,
        observed_fact_kind: Some(fact_kind),
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: payload.run_key,
            call_started_at_unix_millis: payload.reconciled_at_unix_millis,
        },
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form: settle_input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: reclaimed.active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let store_output = call_idempotency_store(
        &deps.idempotency_store,
        params.idempotency_store_params.clone(),
        settle_payload,
    )
    .await
    .map_err(|err| PaymentReconcileError::IdempotencyStore(Box::new(err)))?;
    let settled = expect_stage_outcome_settled(store_output)?;
    let recovered_inputs = extract_released_unconsumed_inputs(
        payload.lock_id,
        fact_kind,
        payload.input_form.signed_intent_form(),
        settled.released_unconsumed_inputs,
    )?;
    let duration_millis = settled
        .settled_at_unix_millis
        .saturating_sub(payload.reconciled_at_unix_millis);
    emit_success_outcome_event(
        "settled_observed_failure",
        fact_kind.name(),
        duration_millis,
    );
    Ok(PaymentReconcileOutcome::SettledObservedFailure(Box::new(
        PaymentReconcileObservedFailure {
            lock_id: payload.lock_id,
            operation_kind: params.payment_plan_params.operation_kind,
            observed_snapshot: snapshot,
            observed_settlement,
            previous_lapsed_token: reclaimed.previous_lapsed_token,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
            recovered_inputs,
        },
    )))
}

pub(super) async fn invoke_and_settle_payment(
    ctx: InvokeAndSettleParams<'_>,
) -> PaymentReconcileReturn {
    let call_payload = PaymentCallPayload {
        context: PaymentExecutionContext {
            idempotency_key: ctx.payload.execution_key,
            fencing_token: ctx.reclaimed.active_fencing_token,
            input_fingerprint: ctx.reclaimed.recorded_fingerprint,
            observed_at_unix_seconds: ctx.payload.observed_at_unix_seconds,
        },
        envelope: PaymentCallEnvelope::ResumeByKey(PaymentResumeByKeyRequest {
            operation_kind: ctx.params.payment_plan_params.operation_kind,
            lock_id: ctx.payload.lock_id,
            expected_output_form: ctx.accepted_forms.output_form,
        }),
    };
    let invoke_res = ctx
        .member
        .port
        .invoke(
            PaymentPortParams {
                plan_params: ctx.params.payment_plan_params.clone(),
            },
            call_payload,
        )
        .await;

    let settlement_output = match invoke_res {
        Ok(output) => output,
        Err(payment_error) => match payment_error.disposition() {
            PaymentDisposition::ValueRefusal => {
                let observation = synthesize_data_only_observation(
                    ctx.params.payment_plan_params.operation_kind,
                    ctx.snapshot.lifecycle_state,
                    ObservedSettlementFactKind::NoEffectObserved,
                    ctx.payload.reconciled_at_unix_millis,
                )?;
                return settle_observed_failure(
                    ctx.deps,
                    &ctx.params,
                    ctx.payload,
                    &ctx.reclaimed,
                    ctx.snapshot,
                    observation,
                    ctx.payload.reconciled_at_unix_millis,
                )
                .await;
            }
            PaymentDisposition::SettledPostEffectFailure => {
                if let Some(PaymentRefusalDetail::ReplayedFailure { outcome }) =
                    payment_error.refusal_detail()
                {
                    let observation = outcome.observation().clone();
                    let settled_at = ctx
                        .payload
                        .reconciled_at_unix_millis
                        .max(observation.observed_at_unix_millis());
                    return settle_observed_failure(
                        ctx.deps,
                        &ctx.params,
                        ctx.payload,
                        &ctx.reclaimed,
                        ctx.snapshot,
                        observation,
                        settled_at,
                    )
                    .await;
                }
                return Err(PaymentReconcileError::PaymentPort(Box::new(payment_error)));
            }
            PaymentDisposition::PreEffectFailure | PaymentDisposition::AmbiguousInFlightFailure => {
                emit_call_deadline_event(
                    ctx.params.payment_plan_params.call_deadline_millis,
                    payment_error.disposition().name(),
                    "invoke_resume_by_key_failed",
                );
                return Err(PaymentReconcileError::PaymentPort(Box::new(payment_error)));
            }
        },
    };

    let outcome_record = validate_settlement_output_and_build_record(
        &settlement_output,
        &SettlementRecordValidationParams {
            params: &ctx.params,
            accepted_forms: &ctx.accepted_forms,
            expected_output_slots: &ctx.expected_output_slots,
            lock_id: ctx.payload.lock_id,
            stage_key: ctx.reclaimed.stage_key,
            active_fencing_token: ctx.reclaimed.active_fencing_token,
            recorded_fingerprint: ctx.reclaimed.recorded_fingerprint,
            recorded_deduplication: ctx.reclaimed.recorded_deduplication.clone(),
        },
    )?;

    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: ctx.reclaimed.stage_key.scope_kind(),
        record_version: ctx.params.payment_plan_params.outcome_record_version,
        outcome_form: ctx.params.expected_outcome_form.clone(),
        observed_fact_kind: None,
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: ctx.payload.run_key,
            call_started_at_unix_millis: ctx.payload.reconciled_at_unix_millis,
        },
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form: settle_input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: ctx.reclaimed.active_fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let store_output = call_idempotency_store(
        &ctx.deps.idempotency_store,
        ctx.params.idempotency_store_params.clone(),
        settle_payload,
    )
    .await
    .map_err(|err| PaymentReconcileError::IdempotencyStore(Box::new(err)))?;
    let settled = expect_stage_outcome_settled(store_output)?;

    if let Some(observed_duration) = ctx.lapsed_refund_duration_seconds {
        emit_max_expiry_window_event(
            ctx.params
                .payment_plan_params
                .max_lock_expiry_window_seconds,
            observed_duration,
            "refund_on_lapsed_deadline_reexecuted",
        );
    }
    let duration_millis = settled
        .settled_at_unix_millis
        .saturating_sub(ctx.payload.reconciled_at_unix_millis);
    let outcome_detail = if ctx.resumed_from_existing_external_state {
        "existing_external_state_settled"
    } else {
        "reexecution_settled"
    };
    emit_success_outcome_event("reconciled_output", outcome_detail, duration_millis);
    Ok(PaymentReconcileOutcome::ReconciledOutput(Box::new(
        PaymentReconcileSettledOutput {
            settlement_output,
            observed_snapshot: ctx.snapshot,
            settled_fencing_token: settled.settled_fencing_token,
            previous_lapsed_token: ctx.reclaimed.previous_lapsed_token,
            settled_at_unix_millis: settled.settled_at_unix_millis,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
            resumed_from_existing_external_state: ctx.resumed_from_existing_external_state,
        },
    )))
}

pub(super) fn build_escalation(
    payload: PaymentReconcilePayload,
    operation_kind: PaymentOperationKind,
    reason: PaymentReconcileEscalationReason,
    observed_snapshot: PaymentLockStatusSnapshot,
    reclaimed: &ReclaimedLeaseContext,
) -> PaymentReconcileOutcome {
    let duration_millis = reclaimed
        .granted_at_unix_millis
        .saturating_sub(payload.reconciled_at_unix_millis);
    emit_success_outcome_event("escalation_required", reason.name(), duration_millis);
    PaymentReconcileOutcome::EscalationRequired(Box::new(PaymentReconcileEscalation {
        lock_id: payload.lock_id,
        operation_kind,
        reason,
        observed_snapshot,
        active_fencing_token: reclaimed.active_fencing_token,
        previous_lapsed_token: reclaimed.previous_lapsed_token,
        lease_expires_at_unix_millis: reclaimed.lease_expires_at_unix_millis,
    }))
}
