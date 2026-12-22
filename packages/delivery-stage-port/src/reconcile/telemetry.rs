//! Secret-free [`DeliveryStageReconcileDeps`] `Debug` formatting, direct `tracing` span/event helpers, and cancel-safe poll-scoped future wrapper for [`super`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::declaration::{DeliveryStageCrashRepetitionBehavior, DeliveryStageOperationKind};

use super::interface::{
    DeliveryStageReconcileDeps, DeliveryStageReconcileError, DeliveryStageReconcileFuture,
    DeliveryStageReconcileOutcome, DeliveryStageReconcileParams, DeliveryStageReconcilePayload,
    DeliveryStageReconcileReturn,
};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

impl Debug for DeliveryStageReconcileDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let delivery_member_names: Vec<&'static str> =
            self.delivery_members.keys().map(|id| id.name()).collect();
        f.debug_struct("DeliveryStageReconcileDeps")
            .field("delivery_members", &delivery_member_names)
            .field("idempotency_store", &self.idempotency_store)
            .finish()
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        encoded.push(char::from(LOWER_HEX_DIGITS[high]));
        encoded.push(char::from(LOWER_HEX_DIGITS[low]));
    }
    encoded
}

pub(super) fn make_reconcile_span(
    params: &DeliveryStageReconcileParams,
    payload: &DeliveryStageReconcilePayload,
) -> tracing::Span {
    let run_key = payload.execution_context.run_key;
    let correlation_id = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    let forms = &params.admitted_output_forms;
    tracing::info_span!(
        "delivery_stage_reconcile",
        run_key_scope = run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = run_key.issued_at_unix_millis(),
        stage_scope_kind = payload.idempotency_key.execution_scope_kind().name(),
        correlation_id = %correlation_id,
        stage_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        stage_identity_digest = %stage_identity_digest,
        operation_kind = forms.admitted_form.operation_kind().name(),
        finality_mode = forms.finality.finality_mode().name(),
        crash_repetition = forms.finality.crash_repetition().name(),
        chain_forms = forms.admitted_form.chain_forms().name(),
        store_namespace = params.store_call_params.plan_params.namespace().as_str(),
        delivery_member_id = forms.member_id.name(),
        store_member_id = params.store_call_params.identifier.name(),
    )
}

pub(super) fn emit_lease_reclaimed_event(
    configured_lease_duration_millis: u64,
    previous_lapsed_token: FencingToken,
    active_fencing_token: FencingToken,
    lease_expires_at_unix_millis: u64,
) {
    tracing::info!(
        governed_setting = "timing_policy.lease_duration_millis",
        configured_lease_duration_millis,
        previous_lapsed_fencing_token = previous_lapsed_token.sequence(),
        active_fencing_token = active_fencing_token.sequence(),
        lease_expires_at_unix_millis,
        "reclaimed lapsed delivery-stage lease"
    );
}

pub(super) fn emit_lease_renewed_event(
    configured_lease_duration_millis: u64,
    active_fencing_token: FencingToken,
    lease_expires_at_unix_millis: u64,
) {
    tracing::info!(
        governed_setting = "timing_policy.lease_duration_millis",
        configured_lease_duration_millis,
        active_fencing_token = active_fencing_token.sequence(),
        lease_expires_at_unix_millis,
        "renewed delivery-stage lease while pending external finality"
    );
}

pub(super) fn emit_rerun_admitted_event(
    operation_kind: DeliveryStageOperationKind,
    crash_repetition: DeliveryStageCrashRepetitionBehavior,
    active_fencing_token: FencingToken,
) {
    tracing::info!(
        governed_setting = "reconcile.admit_crash_repetition_rerun",
        admit_crash_repetition_rerun = true,
        operation_kind = operation_kind.name(),
        crash_repetition = crash_repetition.name(),
        active_fencing_token = active_fencing_token.sequence(),
        "initiating key-only delivery-stage rerun after absent observation"
    );
}

fn emit_ok_outcome_event(
    delivery_member_id: &'static str,
    store_member_id: &'static str,
    operation_kind: &'static str,
    duration_micros: u64,
    outcome: &DeliveryStageReconcileOutcome,
) {
    let reconcile_outcome_kind = outcome.kind().name();
    let (escalation_reason, observed_fact_kind, observed_tier) = match outcome {
        DeliveryStageReconcileOutcome::AlreadySettledOutputs(_)
        | DeliveryStageReconcileOutcome::LiveLeaseHeld(_)
        | DeliveryStageReconcileOutcome::RecordAbsentInStore(_) => (None, None, None),
        DeliveryStageReconcileOutcome::AlreadySettledObservedRefusal(replay) => {
            (None, Some(replay.observed_outcome.fact_kind().name()), None)
        }
        DeliveryStageReconcileOutcome::SettledFromExternalObservation(settled) => {
            (None, None, Some(settled.observed_tier.name()))
        }
        DeliveryStageReconcileOutcome::SettledAfterRerun(settled) => {
            (None, None, settled.observed_tier.map(|tier| tier.name()))
        }
        DeliveryStageReconcileOutcome::SettledObservedRefusal(settled) => {
            (None, Some(settled.observation.fact_kind().name()), None)
        }
        DeliveryStageReconcileOutcome::StillPending(pending) => {
            (None, None, pending.observed_tier.map(|tier| tier.name()))
        }
        DeliveryStageReconcileOutcome::EscalationRequired(esc) => (
            Some(esc.reason.name()),
            None,
            esc.observed_tier.map(|tier| tier.name()),
        ),
    };
    tracing::info!(
        outcome = "ok",
        duration_micros,
        delivery_member_id,
        store_member_id,
        operation_kind,
        reconcile_outcome_kind,
        escalation_reason = escalation_reason.unwrap_or("none"),
        observed_fact_kind = observed_fact_kind.unwrap_or("none"),
        observed_tier = observed_tier.unwrap_or("none"),
        "delivery_stage_reconcile completed"
    );
}

fn emit_err_outcome_event(
    delivery_member_id: &'static str,
    store_member_id: &'static str,
    operation_kind: &'static str,
    duration_micros: u64,
    error: &DeliveryStageReconcileError,
) {
    let error_kind = error.kind().name();
    let (disposition, refusal_kind, port_defect) = match error {
        DeliveryStageReconcileError::IdempotencyStore { source, .. } => {
            let summary = source.instrumentation_summary();
            (
                Some(summary.disposition.name()),
                summary.refusal_kind.map(|kind| kind.name()),
                None,
            )
        }
        DeliveryStageReconcileError::DeliveryStageInspection { source, .. }
        | DeliveryStageReconcileError::DeliveryStageRerun { source, .. } => (
            Some(source.disposition().name()),
            source.refusal_kind().map(|kind| kind.name()),
            None,
        ),
        DeliveryStageReconcileError::NonConformantPortOutput { defect, .. } => {
            (None, None, Some(defect.name()))
        }
        DeliveryStageReconcileError::UnselectedDeliveryMember { .. }
        | DeliveryStageReconcileError::ZeroReconcileStartTimestamp
        | DeliveryStageReconcileError::AdmittedOutputFormsInconsistent
        | DeliveryStageReconcileError::DeliveryOnlyOwnershipGuardMissing { .. }
        | DeliveryStageReconcileError::ExecutionScopeDisallowed { .. }
        | DeliveryStageReconcileError::ExpectedOutcomeFormInvalid { .. }
        | DeliveryStageReconcileError::StorePlanMissingRequiredOperation { .. } => {
            (None, None, None)
        }
    };
    tracing::warn!(
        outcome = "err",
        duration_micros,
        delivery_member_id,
        store_member_id,
        operation_kind,
        error_kind,
        disposition = disposition.unwrap_or("none"),
        refusal_kind = refusal_kind.unwrap_or("none"),
        port_defect = port_defect.unwrap_or("none"),
        "delivery_stage_reconcile failed"
    );
}

pub(super) struct ReconcileInstrumentationMeta {
    pub(super) span: tracing::Span,
    pub(super) delivery_member_id: &'static str,
    pub(super) store_member_id: &'static str,
    pub(super) operation_kind: &'static str,
    pub(super) started_at: Instant,
}

struct InstrumentedReconcileFuture<'a> {
    meta: ReconcileInstrumentationMeta,
    inner: DeliveryStageReconcileFuture<'a>,
}

impl Future for InstrumentedReconcileFuture<'_> {
    type Output = DeliveryStageReconcileReturn;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _entered = this.meta.span.enter();
        match this.inner.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(outcome) => {
                let duration_micros =
                    u64::try_from(this.meta.started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
                match &outcome {
                    Ok(ok_outcome) => emit_ok_outcome_event(
                        this.meta.delivery_member_id,
                        this.meta.store_member_id,
                        this.meta.operation_kind,
                        duration_micros,
                        ok_outcome,
                    ),
                    Err(err_outcome) => emit_err_outcome_event(
                        this.meta.delivery_member_id,
                        this.meta.store_member_id,
                        this.meta.operation_kind,
                        duration_micros,
                        err_outcome,
                    ),
                }
                Poll::Ready(outcome)
            }
        }
    }
}

pub(super) fn instrument_reconcile_future<'a>(
    meta: ReconcileInstrumentationMeta,
    inner: DeliveryStageReconcileFuture<'a>,
) -> DeliveryStageReconcileFuture<'a> {
    Box::pin(InstrumentedReconcileFuture { meta, inner })
}
