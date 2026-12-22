//! Direct workspace `tracing` span construction, write-only monotonic duration timer, and poll-scoped secret-free outcome instrumentation for [`super::call_submission`].

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{SubmissionIdentifier, SubmissionPlanParameters};
use crate::error::{SubmissionError, SubmissionRefusalDetail};
use crate::port::{
    SubmissionInvocationEnvelope, SubmissionOutput, SubmissionPortFuture, SubmissionPortPayload,
    SubmissionPortReturn,
};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = LOWER_HEX_DIGITS
            .get(usize::from(byte >> 4_u8))
            .copied()
            .unwrap_or(b'0');
        let low = LOWER_HEX_DIGITS
            .get(usize::from(byte & 0x0F_u8))
            .copied()
            .unwrap_or(b'0');
        out.push(char::from(high));
        out.push(char::from(low));
    }
    out
}

pub(super) struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl TelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

const fn envelope_kind_label(envelope: &SubmissionInvocationEnvelope) -> &'static str {
    match envelope {
        SubmissionInvocationEnvelope::Fresh(_) => "fresh",
        SubmissionInvocationEnvelope::ResumeByKey(_) => "resume_by_key",
    }
}

pub(super) fn build_call_span(
    identifier: SubmissionIdentifier,
    plan_params: &SubmissionPlanParameters,
    payload: &SubmissionPortPayload,
) -> tracing::Span {
    let run_key = encode_lower_hex(payload.idempotency_key.correlation_id());
    let execution_scope = payload.idempotency_key.execution_scope_kind().name();
    let stage_id = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    let operation_kind = plan_params.operation_kind().name();
    let member = identifier.name();
    let funding_mode = plan_params.funding_mode().name();
    let finality_mode = plan_params.finality_mode().name();
    let envelope_kind = envelope_kind_label(&payload.envelope);
    let signed_intent_form = plan_params.signed_intent_form().name();
    let tls_profile_form = plan_params.tls_profile_form().name();
    tracing::info_span!(
        "submission_port.call",
        run_key = run_key.as_str(),
        execution_scope = execution_scope,
        stage_id = stage_id.as_str(),
        operation_kind = operation_kind,
        member = member,
        funding_mode = funding_mode,
        finality_mode = finality_mode,
        envelope_kind = envelope_kind,
        signed_intent_form = signed_intent_form,
        tls_profile_form = tls_profile_form,
    )
}

fn emit_ok_outcome_event(output: &SubmissionOutput, duration_micros: u64) {
    let (output_kind, receipt_form) = match output {
        SubmissionOutput::Receipt(receipt) => ("receipt", receipt.form_descriptor().name()),
        SubmissionOutput::Pending(_) => ("pending", "none"),
        SubmissionOutput::Absent(_) => ("absent", "none"),
        SubmissionOutput::ObservedRefusal(_) => ("observed_refusal", "none"),
    };
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        output_kind = output_kind,
        receipt_form = receipt_form,
        "submission_port.call completed"
    );
}

fn emit_err_outcome_event(error: &SubmissionError, duration_micros: u64) {
    let disposition = error.disposition().name();
    let recovery_action = error.recovery_action().name();
    let cause_kind = error.cause_kind().name();
    let refusal_detail = error
        .refusal_detail()
        .map_or("none", SubmissionRefusalDetail::name);
    let unconsumed_signed_intent_form = error
        .unconsumed_signed_intent_form()
        .map_or("none", SignedIntentFormDescriptor::name);
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        disposition = disposition,
        recovery_action = recovery_action,
        cause_kind = cause_kind,
        refusal_detail = refusal_detail,
        unconsumed_signed_intent_form = unconsumed_signed_intent_form,
        "submission_port.call refused or failed"
    );
}

fn emit_outcome_event(outcome: &SubmissionPortReturn, duration_micros: u64) {
    match outcome {
        Ok(output) => emit_ok_outcome_event(output, duration_micros),
        Err(error) => emit_err_outcome_event(error, duration_micros),
    }
}

struct InstrumentedSubmissionFuture<'a> {
    span: tracing::Span,
    timer: TelemetryTimer,
    inner: SubmissionPortFuture<'a>,
}

impl Future for InstrumentedSubmissionFuture<'_> {
    type Output = SubmissionPortReturn;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _entered = this.span.enter();
        match this.inner.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(outcome) => {
                emit_outcome_event(&outcome, this.timer.elapsed_micros());
                Poll::Ready(outcome)
            }
        }
    }
}

pub(super) fn instrument_future<'a>(
    span: tracing::Span,
    timer: TelemetryTimer,
    inner: SubmissionPortFuture<'a>,
) -> SubmissionPortFuture<'a> {
    Box::pin(InstrumentedSubmissionFuture { span, timer, inner })
}
