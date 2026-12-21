//! Custom secret-free `Debug` for [`CasRegisteredMember`], lowercase-hex correlation formatting, and poll-scoped `Send` `tracing` span/event instrumentation for [`super::call_cas`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::error::{CasError, CasErrorCauseRef};
use crate::port::{CasCallFuture, CasCallPayload, CasCallReturn};

use super::interface::{CasCallParams, CasRegisteredMember};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

impl Debug for CasRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CasRegisteredMember")
            .field("identifier", &self.declaration.identifier())
            .field("declaration", &self.declaration)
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

pub(super) fn make_call_span(params: CasCallParams, payload: &CasCallPayload) -> tracing::Span {
    let correlation_id_hex = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_identity_digest_hex =
        encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "cas_port.call",
        run_key = %correlation_id_hex,
        stage_id = %stage_identity_digest_hex,
        member_id = params.identifier.name(),
        scope = payload.idempotency_key.scope_kind().name(),
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        operation = params.plan_params.operation.name(),
        envelope = payload.envelope.kind().name(),
    )
}

fn emit_outcome_event(outcome: &CasCallReturn) {
    match outcome {
        Ok(output) => {
            tracing::info!(
                outcome = "ok",
                operation = output.operation_kind().name(),
                has_fencing_token = output.settled_fencing_token().is_some(),
                "cas_port.call completed"
            );
        }
        Err(error) => {
            let refusal_classification = match error.cause() {
                CasErrorCauseRef::Refusal { detail, .. } => detail.to_string(),
                CasErrorCauseRef::Member { identifier, .. } => {
                    format!("opaque_member_source({})", identifier.name())
                }
            };
            let ticket_summary = match error.unconsumed_single_use_ticket_form() {
                Some(form) => format!("{form:?}"),
                None => "none".to_owned(),
            };
            tracing::warn!(
                outcome = "err",
                operation = error.operation().name(),
                disposition = error.disposition().name(),
                refusal_detail = %refusal_classification,
                recovery_action = error.recovery_action().name(),
                single_use_ticket_form = %ticket_summary,
                "cas_port.call failed"
            );
        }
    }
}

struct InstrumentedCallFuture<'a> {
    span: tracing::Span,
    inner: CasCallFuture<'a>,
}

impl Future for InstrumentedCallFuture<'_> {
    type Output = CasCallReturn;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _entered = this.span.enter();
        match this.inner.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(outcome) => {
                emit_outcome_event(&outcome);
                Poll::Ready(outcome)
            }
        }
    }
}

pub(super) fn instrument_call_future<'a>(
    span: tracing::Span,
    inner: CasCallFuture<'a>,
) -> CasCallFuture<'a> {
    Box::pin(InstrumentedCallFuture { span, inner })
}

pub(super) fn ready_error_future<'a>(span: tracing::Span, error: CasError) -> CasCallFuture<'a> {
    instrument_call_future(span, Box::pin(std::future::ready(Err(error))))
}
