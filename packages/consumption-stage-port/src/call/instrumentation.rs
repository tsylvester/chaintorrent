//! Custom secret-free `Debug` for [`ConsumptionStageCallDeps`] and poll-scoped `Send` `tracing` instrumentation for [`super::call_consumption_stage`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use crate::declaration::{ConsumptionOperationKind, ConsumptionStageOutput};
use crate::error::{ConsumptionStageRefusalDetail, PendingSettlementCeilingReport};
use crate::port::{ConsumptionStageCallFuture, ConsumptionStageCallReturn};

use super::interface::{ConsumptionStageCallDeps, ConsumptionStageCallParams};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

impl Debug for ConsumptionStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("ConsumptionStageCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        encoded.push(char::from(LOWER_HEX_DIGITS[high]));
        encoded.push(char::from(LOWER_HEX_DIGITS[low]));
    }
    encoded
}

pub(super) fn make_call_span(
    params: &ConsumptionStageCallParams,
    payload: &crate::declaration::ConsumptionStagePayload,
) -> tracing::Span {
    let run_key = payload.execution_context.run_key();
    let correlation_id = encode_lower_hex(run_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(run_key.stage_identity_digest());
    tracing::info_span!(
        "consumption_stage_call",
        execution_scope_kind = run_key.execution_scope_kind().name(),
        correlation_id = %correlation_id,
        issued_at_unix_millis = run_key.issued_at_unix_millis(),
        stage_identity_digest = %stage_identity_digest,
        operation = params.plan_params.operation().name(),
        member_id = params.identifier.name(),
    )
}

pub(super) fn emit_max_decrypt_piece_range_bound_event(
    operation: ConsumptionOperationKind,
    actual_count: usize,
    max_count: usize,
) {
    tracing::warn!(
        governing_setting = "MAX_DECRYPT_PIECE_RANGE_COUNT",
        operation = operation.name(),
        actual_count,
        max_count,
        "consumption_stage_call reached MAX_DECRYPT_PIECE_RANGE_COUNT bound"
    );
}

pub(super) fn emit_max_batch_size_bound_event(
    operation: ConsumptionOperationKind,
    context_count: usize,
    page_limit: u16,
    max_batch_size: u16,
) {
    tracing::warn!(
        governing_setting = "max_batch_size",
        operation = operation.name(),
        context_count,
        page_limit,
        max_batch_size,
        "consumption_stage_call reached max_batch_size bound"
    );
}

fn emit_pending_settlement_backoff_bound_event(
    operation: ConsumptionOperationKind,
    report: PendingSettlementCeilingReport,
) {
    tracing::warn!(
        governing_setting = "pending_settlement_backoff",
        operation = operation.name(),
        attempts_made = report.attempts_made(),
        max_attempts = report.max_attempts(),
        max_delay_millis = report.max_delay_millis(),
        total_deadline_millis = report.total_deadline_millis(),
        "consumption_stage_call reached pending_settlement_backoff retry ceiling"
    );
}

const fn output_classification(output: &ConsumptionStageOutput) -> &'static str {
    match output {
        ConsumptionStageOutput::AttemptAuthorization(_) => "attempt_authorization",
        ConsumptionStageOutput::DecryptedPieceGroup(_) => "decrypted_piece_group",
        ConsumptionStageOutput::IntervalZeroization(_) => "interval_zeroization",
    }
}

fn emit_outcome_event(
    member_id: &'static str,
    operation: ConsumptionOperationKind,
    duration_micros: u64,
    outcome: &ConsumptionStageCallReturn,
) {
    match outcome {
        Ok(output) => {
            tracing::info!(
                outcome = "ok",
                member_id,
                operation = operation.name(),
                output_classification = output_classification(output),
                duration_micros,
                "consumption_stage_call completed"
            );
        }
        Err(error) => {
            if let Some(ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted {
                ceiling_report,
            }) = error.refusal_detail()
            {
                emit_pending_settlement_backoff_bound_event(operation, *ceiling_report);
            }
            let refusal_detail_kind = match error.refusal_detail() {
                Some(detail) => detail.kind().name(),
                None => "none",
            };
            tracing::warn!(
                outcome = "err",
                member_id,
                operation = operation.name(),
                duration_micros,
                disposition = error.disposition().name(),
                failed_capability = error.failed_capability().name(),
                recovery_action = error.recovery_action().name(),
                refusal_detail_kind,
                has_member_source = error.has_member_source(),
                unconsumed_single_use_count = error.unconsumed_single_use_input_count(),
                "consumption_stage_call failed"
            );
        }
    }
}

struct InstrumentedCallFuture<'a> {
    span: tracing::Span,
    member_id: &'static str,
    operation: ConsumptionOperationKind,
    started_at: Instant,
    inner: ConsumptionStageCallFuture<'a>,
}

impl Future for InstrumentedCallFuture<'_> {
    type Output = ConsumptionStageCallReturn;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _entered = this.span.enter();
        match this.inner.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(outcome) => {
                let duration_micros =
                    u64::try_from(this.started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
                emit_outcome_event(this.member_id, this.operation, duration_micros, &outcome);
                Poll::Ready(outcome)
            }
        }
    }
}

pub(super) fn instrument_call_future<'a>(
    span: tracing::Span,
    member_id: &'static str,
    operation: ConsumptionOperationKind,
    started_at: Instant,
    inner: ConsumptionStageCallFuture<'a>,
) -> ConsumptionStageCallFuture<'a> {
    Box::pin(InstrumentedCallFuture {
        span,
        member_id,
        operation,
        started_at,
        inner,
    })
}
