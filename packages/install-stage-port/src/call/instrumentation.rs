//! Secret-free `Debug` diagnostics for [`InstallStageRegisteredMember`] and [`InstallStageCallDeps`], plus poll-scoped `Send` `tracing` instrumentation for [`super::call_install_stage`].

use std::fmt::{self, Debug, Formatter, Write};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use crate::declaration::InstallOperationKind;
use crate::port::{
    InstallStageCallFuture, InstallStageInvocationKind, InstallStagePortPayload,
    InstallStagePortResult,
};

use super::interface::{
    InstallStageCallDeps, InstallStageCallParams, InstallStageRegisteredMember,
};

impl Debug for InstallStageRegisteredMember<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageRegisteredMember")
            .field("declaration", self.declaration)
            .field("port", &"<dyn IInstallStagePort>")
            .finish()
    }
}

impl Debug for InstallStageCallDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallStageCallDeps")
            .field("members", &self.members)
            .field("admit_composition", &"<fn AdmitInstallStageCompositionFn>")
            .finish()
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

pub(super) fn make_call_span(
    params: &InstallStageCallParams,
    payload: &InstallStagePortPayload,
) -> tracing::Span {
    let correlation_id = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "install_stage_call",
        execution_scope_kind = payload.idempotency_key.execution_scope_kind().name(),
        correlation_id = %correlation_id,
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        stage_identity_digest = %stage_identity_digest,
        operation = params.acceptance_plan_params.stage_params.operation().name(),
        invocation_kind = payload.invocation_kind().name(),
        member_id = params.identifier.name(),
    )
}

fn emit_outcome_event(
    member_id: &'static str,
    operation: InstallOperationKind,
    invocation_kind: InstallStageInvocationKind,
    duration_micros: u64,
    outcome: &InstallStagePortResult,
) {
    match outcome {
        Ok(output) => {
            tracing::info!(
                outcome = "ok",
                member_id,
                operation = operation.name(),
                invocation_kind = invocation_kind.name(),
                duration_micros,
                output_slot_count = output.present_slots().len(),
                admits_protected_operations = output.admits_protected_operations(),
                completed_checkpoint_count =
                    output.checkpoint_ledger_receipt.completed_checkpoints.len(),
                "install_stage_call completed"
            );
        }
        Err(error) => {
            let refusal_detail = match error.refusal_detail() {
                Some(detail) => detail.name(),
                None => "none",
            };
            let unconsumed_input_forms = error.unconsumed_input_forms();
            tracing::warn!(
                outcome = "err",
                member_id,
                operation = operation.name(),
                invocation_kind = invocation_kind.name(),
                duration_micros,
                disposition = error.disposition().name(),
                safe_recovery_action = error.safe_recovery_action().name(),
                refusal_detail,
                has_member_source = error.member_source().is_some(),
                unconsumed_input_forms = ?unconsumed_input_forms,
                "install_stage_call failed"
            );
        }
    }
}

struct InstrumentedCallFuture<'a> {
    span: tracing::Span,
    member_id: &'static str,
    operation: InstallOperationKind,
    invocation_kind: InstallStageInvocationKind,
    started_at: Instant,
    inner: InstallStageCallFuture<'a>,
}

impl Future for InstrumentedCallFuture<'_> {
    type Output = InstallStagePortResult;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _entered = this.span.enter();
        match this.inner.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(outcome) => {
                let duration_micros =
                    u64::try_from(this.started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
                emit_outcome_event(
                    this.member_id,
                    this.operation,
                    this.invocation_kind,
                    duration_micros,
                    &outcome,
                );
                Poll::Ready(outcome)
            }
        }
    }
}

pub(super) fn instrument_call_future<'a>(
    span: tracing::Span,
    member_id: &'static str,
    operation: InstallOperationKind,
    invocation_kind: InstallStageInvocationKind,
    started_at: Instant,
    inner: InstallStageCallFuture<'a>,
) -> InstallStageCallFuture<'a> {
    Box::pin(InstrumentedCallFuture {
        span,
        member_id,
        operation,
        invocation_kind,
        started_at,
        inner,
    })
}
