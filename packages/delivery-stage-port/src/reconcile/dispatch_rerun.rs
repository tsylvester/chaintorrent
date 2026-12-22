//! Absent-observation policy, key-only `IDeliveryStagePort::invoke(ResumeByKey)` rerun handling, and observed-refusal settlement helpers for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement, StageIdempotencyKey,
};
use idempotency_store_port::declaration::ServiceDeduplicationIdentity;
use idempotency_store_port::port::ResumedInFlightStage;

use crate::declaration::DeliveryStageCrashRepetitionBehavior;
use crate::error::{DeliveryStageDisposition, DeliveryStageRefusalDetail};
use crate::port::{
    DeliveryStageAbsentStatus, DeliveryStageInvocationEnvelope, DeliveryStagePortPayload,
    DeliveryStageResumeByKeyRequest,
};

use super::interface::{
    DeliveryStageEscalationReason, DeliveryStageReconcileDeps, DeliveryStageReconcileError,
    DeliveryStageReconcileEscalation, DeliveryStageReconcileOutcome, DeliveryStageReconcileParams,
    DeliveryStageReconcilePayload, DeliveryStageReconcilePortDefect, DeliveryStageReconcileReturn,
    ReconciledObservedRefusalSettlement, ReconciledRerunSettlement,
};
use super::settlement::{
    SettleObservedCallParams, SettleOutputProductsCallParams, call_settle_observed_settlement,
    call_settle_output_products, synthesize_no_effect_observation,
};
use super::telemetry::emit_rerun_admitted_event;
use super::validation::{
    ReframeOutputProductsParams, ValidateRerunOutputParams, ValidatedPreDispatch,
    reframe_output_products_record, validate_rerun_output,
};

pub(super) struct ReclaimedLeaseCtx {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) previous_lapsed_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: Option<ServiceDeduplicationIdentity>,
}

impl ReclaimedLeaseCtx {
    pub(super) fn from_resumed(
        stage_key: StageIdempotencyKey,
        resumed: ResumedInFlightStage,
    ) -> Self {
        let recorded_fingerprint = resumed.recorded_fingerprint.composite_fingerprint();
        drop(resumed.in_flight_custody_slots);
        Self {
            stage_key,
            active_fencing_token: resumed.active_fencing_token,
            previous_lapsed_token: resumed.previous_lapsed_token,
            lease_expires_at_unix_millis: resumed.lease_expires_at_unix_millis,
            recorded_fingerprint,
            recorded_deduplication: resumed.recorded_deduplication,
        }
    }
}

pub(super) fn build_escalation_outcome(
    payload: &DeliveryStageReconcilePayload,
    pre: &ValidatedPreDispatch<'_>,
    reclaimed: &ReclaimedLeaseCtx,
    reason: DeliveryStageEscalationReason,
    observed_tier: Option<protocol_products::deployment_identity::SettlementTierIdentifier>,
) -> DeliveryStageReconcileOutcome {
    DeliveryStageReconcileOutcome::EscalationRequired(Box::new(DeliveryStageReconcileEscalation {
        stage_key: payload.idempotency_key,
        operation_kind: pre.operation_kind,
        active_fencing_token: reclaimed.active_fencing_token,
        previous_lapsed_token: reclaimed.previous_lapsed_token,
        lease_expires_at_unix_millis: reclaimed.lease_expires_at_unix_millis,
        input_fingerprint: reclaimed.recorded_fingerprint,
        reason,
        observed_tier,
    }))
}

pub(super) async fn settle_observed_refusal_outcome(
    deps: &DeliveryStageReconcileDeps,
    params: &DeliveryStageReconcileParams,
    payload: &DeliveryStageReconcilePayload,
    pre: &ValidatedPreDispatch<'_>,
    reclaimed: ReclaimedLeaseCtx,
    observation: ObservedServiceSettlement,
) -> DeliveryStageReconcileReturn {
    let settled_response = call_settle_observed_settlement(SettleObservedCallParams {
        store_deps: &deps.idempotency_store,
        store_call_params: &params.store_call_params,
        execution_context: payload.execution_context,
        stage_key: reclaimed.stage_key,
        input_fingerprint: reclaimed.recorded_fingerprint,
        deduplication_identity: reclaimed.recorded_deduplication,
        record_version: params
            .admitted_output_forms
            .finality
            .outcome_record_version(),
        active_fencing_token: reclaimed.active_fencing_token,
        observation: observation.clone(),
    })
    .await?;
    Ok(DeliveryStageReconcileOutcome::SettledObservedRefusal(
        Box::new(ReconciledObservedRefusalSettlement {
            stage_key: payload.idempotency_key,
            operation_kind: pre.operation_kind,
            settled_fencing_token: reclaimed.active_fencing_token,
            previous_lapsed_token: reclaimed.previous_lapsed_token,
            observation,
            settled_response,
        }),
    ))
}

pub(super) async fn handle_absent_snapshot(
    deps: &DeliveryStageReconcileDeps,
    params: &DeliveryStageReconcileParams,
    payload: &DeliveryStageReconcilePayload,
    pre: ValidatedPreDispatch<'_>,
    reclaimed: ReclaimedLeaseCtx,
    absent: DeliveryStageAbsentStatus,
) -> DeliveryStageReconcileReturn {
    let crash_repetition = params.admitted_output_forms.finality.crash_repetition();
    let disallow_rerun = match crash_repetition {
        DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement => true,
        DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey
        | DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease => {
            !params.admit_crash_repetition_rerun
        }
    };
    if disallow_rerun {
        let observation = synthesize_no_effect_observation(
            absent.observed_at_unix_millis.get(),
            reclaimed.active_fencing_token,
        )?;
        return settle_observed_refusal_outcome(
            deps,
            params,
            payload,
            &pre,
            reclaimed,
            observation,
        )
        .await;
    }

    if crash_repetition == DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease
        && reclaimed.recorded_deduplication.is_none()
    {
        return Ok(build_escalation_outcome(
            payload,
            &pre,
            &reclaimed,
            DeliveryStageEscalationReason::MissingDeduplicationIdentity,
            None,
        ));
    }

    emit_rerun_admitted_event(
        pre.operation_kind,
        crash_repetition,
        reclaimed.active_fencing_token,
    );

    let invoke_payload = DeliveryStagePortPayload {
        idempotency_key: payload.idempotency_key,
        fencing_token: Some(reclaimed.active_fencing_token),
        input_fingerprint: Some(reclaimed.recorded_fingerprint),
        envelope: DeliveryStageInvocationEnvelope::ResumeByKey(DeliveryStageResumeByKeyRequest {
            operation_kind: pre.operation_kind,
            deployment_id: payload.deployment_id.clone(),
            entitlement_id: payload.entitlement_id.clone(),
            target_interval: payload.target_interval.clone(),
        }),
    };

    let output = match pre.member.invoke(pre.port_params, invoke_payload).await {
        Ok(out) => out,
        Err(delivery_error) => {
            if let Some(DeliveryStageRefusalDetail::ReplayedFailure { outcome }) =
                delivery_error.refusal_detail()
            {
                let observation = outcome.observation().clone();
                if observation.observed_at_unix_millis()
                    < payload.idempotency_key.issued_at_unix_millis()
                {
                    return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                        defect:
                            DeliveryStageReconcilePortDefect::SettlementTimestampPrecedesKeyIssue,
                        active_fencing_token: reclaimed.active_fencing_token,
                    });
                }
                return settle_observed_refusal_outcome(
                    deps,
                    params,
                    payload,
                    &pre,
                    reclaimed,
                    observation,
                )
                .await;
            }
            return match delivery_error.disposition() {
                DeliveryStageDisposition::PreEffectFailure => {
                    Err(DeliveryStageReconcileError::DeliveryStageRerun {
                        operation_kind: pre.operation_kind,
                        active_fencing_token: reclaimed.active_fencing_token,
                        source: Box::new(delivery_error),
                    })
                }
                DeliveryStageDisposition::ValueRefusal => {
                    let observation = synthesize_no_effect_observation(
                        absent.observed_at_unix_millis.get(),
                        reclaimed.active_fencing_token,
                    )?;
                    settle_observed_refusal_outcome(
                        deps,
                        params,
                        payload,
                        &pre,
                        reclaimed,
                        observation,
                    )
                    .await
                }
                DeliveryStageDisposition::AmbiguousInFlightFailure
                | DeliveryStageDisposition::SettledPostEffectFailure => {
                    Ok(build_escalation_outcome(
                        payload,
                        &pre,
                        &reclaimed,
                        DeliveryStageEscalationReason::AmbiguousRerunOutcome,
                        None,
                    ))
                }
            };
        }
    };

    let validated = validate_rerun_output(ValidateRerunOutputParams {
        actual_scope: pre.actual_scope,
        admitted_form: params.admitted_output_forms.admitted_form,
        handover_slot: pre.handover_slot,
        key_issued_at_unix_millis: payload.idempotency_key.issued_at_unix_millis(),
        active_fencing_token: reclaimed.active_fencing_token,
        output,
    })?;

    let record_version = params
        .admitted_output_forms
        .finality
        .outcome_record_version();
    let outcome_record = reframe_output_products_record(ReframeOutputProductsParams {
        namespace: params.store_call_params.plan_params.namespace().clone(),
        stage_key: reclaimed.stage_key,
        input_fingerprint: reclaimed.recorded_fingerprint,
        deduplication_identity: reclaimed.recorded_deduplication,
        record_version,
        active_fencing_token: reclaimed.active_fencing_token,
        settled_at_unix_millis: validated.settled_at_unix_millis,
        output_envelope: validated.output_envelope,
        output_slot_declarations: pre.output_slot_declarations,
        expected_outcome_form: &payload.expected_outcome_form,
    })?;

    let settled_response = call_settle_output_products(SettleOutputProductsCallParams {
        store_deps: &deps.idempotency_store,
        store_call_params: &params.store_call_params,
        execution_context: payload.execution_context,
        record_version,
        expected_outcome_form: payload.expected_outcome_form.clone(),
        active_fencing_token: reclaimed.active_fencing_token,
        outcome_record,
        single_use_output_custody: validated.single_use_output_custody,
    })
    .await?;

    Ok(DeliveryStageReconcileOutcome::SettledAfterRerun(Box::new(
        ReconciledRerunSettlement {
            stage_key: payload.idempotency_key,
            operation_kind: pre.operation_kind,
            settled_fencing_token: reclaimed.active_fencing_token,
            previous_lapsed_token: reclaimed.previous_lapsed_token,
            observed_tier: validated.observed_tier,
            settled_response,
        },
    )))
}
