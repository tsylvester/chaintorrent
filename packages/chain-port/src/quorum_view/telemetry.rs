//! Direct workspace `tracing` span and outcome instrumentation under [`CHAIN_QUORUM_VIEW_SPAN_TARGET`] and lock-free `std`-only concurrent future joiner for [`super::read_quorum_view`].

use std::fmt::Write;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::error::ChainRefusalDetail;

use super::interface::{
    BoxedSendFuture, BoxedSendFutureVec, CHAIN_QUORUM_VIEW_SPAN_TARGET, QuorumViewError,
    ReadQuorumViewParams, ReadQuorumViewPayload, ReadQuorumViewReturn, ReadQuorumViewSuccessReturn,
};

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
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

pub(super) fn build_quorum_view_span(
    params: &ReadQuorumViewParams,
    payload: &ReadQuorumViewPayload,
) -> tracing::Span {
    let member_id = params.chain_identifier.name();
    let operation = params.plan_params.operation().name();
    let clock_identifier = params.clock_identifier.name();
    let reference_mode = payload.reference_selection.mode().name();
    let query_kind = payload.query.query_kind().name();
    match payload.observation_context.stage_idempotency_key() {
        Some(stage_key) => {
            let run_key = encode_lowercase_hex(stage_key.correlation_id());
            let stage_id = encode_lowercase_hex(stage_key.stage_identity_digest());
            tracing::info_span!(
                target: CHAIN_QUORUM_VIEW_SPAN_TARGET,
                "chain_port.quorum_view",
                run_key = run_key.as_str(),
                stage_id = stage_id.as_str(),
                member_id = member_id,
                operation = operation,
                clock_identifier = clock_identifier,
                reference_mode = reference_mode,
                query_kind = query_kind,
            )
        }
        None => tracing::info_span!(
            target: CHAIN_QUORUM_VIEW_SPAN_TARGET,
            "chain_port.quorum_view",
            run_key = tracing::field::Empty,
            stage_id = tracing::field::Empty,
            member_id = member_id,
            operation = operation,
            clock_identifier = clock_identifier,
            reference_mode = reference_mode,
            query_kind = query_kind,
        ),
    }
}

fn emit_ok_event(duration_micros: u64, success: &ReadQuorumViewSuccessReturn) {
    let agreeing_count = u8::try_from(success.agreeing_ordinals.len()).unwrap_or(u8::MAX);
    tracing::info!(
        target: CHAIN_QUORUM_VIEW_SPAN_TARGET,
        outcome = "ok",
        duration_micros = duration_micros,
        member_id = success.chain_identifier.name(),
        operation = success.verified_output.operation().name(),
        output_slot = success.verified_output.output_slot().name(),
        configured_endpoint_count = success.configured_endpoint_count,
        reachable_endpoint_count = success.reachable_endpoint_count,
        agreeing_endpoint_count = agreeing_count,
        has_chain_pq_proofs = success.verified_chain_pq_proofs.is_some(),
    );
}

fn emit_err_event(duration_micros: u64, error: &QuorumViewError) {
    let recovery_action = error.recovery_action().name();
    let mut chain_disposition: Option<&'static str> = None;
    let mut quorum_failure_kind: Option<&'static str> = None;
    let mut clock_disposition: Option<&'static str> = None;
    let error_category = match error {
        QuorumViewError::Validation(_) => "validation",
        QuorumViewError::Chain(chain_err) => {
            chain_disposition = Some(chain_err.disposition().name());
            if let Some(ChainRefusalDetail::QuorumVerification(quorum)) = chain_err.refusal_detail()
            {
                quorum_failure_kind = Some(quorum.failure_kind().name());
            }
            "chain"
        }
        QuorumViewError::LedgerViews(_) => "ledger_views",
        QuorumViewError::ChainInvariant(_) => "chain_invariant",
        QuorumViewError::Clock(clock_err) => {
            clock_disposition = Some(clock_err.disposition().name());
            "clock"
        }
        QuorumViewError::ClockDeclaration(_) => "clock_declaration",
        QuorumViewError::IdempotencyPrimitives(_) => "idempotency_primitives",
        QuorumViewError::BackwardClockRegression(_) => "backward_clock_regression",
        QuorumViewError::LicenseWindowClampedExpired(_) => "license_window_clamped_expired",
    };
    tracing::warn!(
        target: CHAIN_QUORUM_VIEW_SPAN_TARGET,
        outcome = "err",
        duration_micros = duration_micros,
        error_category = error_category,
        chain_disposition = chain_disposition,
        quorum_failure_kind = quorum_failure_kind,
        clock_disposition = clock_disposition,
        recovery_action = recovery_action,
    );
}

pub(super) fn emit_quorum_view_outcome_event(duration_micros: u64, outcome: &ReadQuorumViewReturn) {
    match outcome {
        Ok(success) => emit_ok_event(duration_micros, success),
        Err(error) => emit_err_event(duration_micros, error),
    }
}

/// Lock-free pure-`std` concurrent future joiner polling all bounded per-endpoint futures without holding any lock guard across `.await`.
pub(super) struct JoinAll<'a, T> {
    pending: Vec<Option<BoxedSendFuture<'a, T>>>,
    results: Vec<Option<T>>,
}

impl<'a, T> JoinAll<'a, T> {
    pub(super) fn new(futures: BoxedSendFutureVec<'a, T>) -> Self {
        let len = futures.len();
        let mut results = Vec::with_capacity(len);
        for _ in 0..len {
            results.push(None);
        }
        let pending = futures.into_iter().map(Some).collect();
        Self { pending, results }
    }
}

impl<T: Unpin> Future for JoinAll<'_, T> {
    type Output = Vec<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut all_ready = true;
        for (slot, out) in this.pending.iter_mut().zip(this.results.iter_mut()) {
            if let Some(fut) = slot.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(value) => {
                        *out = Some(value);
                        *slot = None;
                    }
                    Poll::Pending => {
                        all_ready = false;
                    }
                }
            }
        }
        if all_ready {
            let collected = this.results.drain(..).flatten().collect();
            Poll::Ready(collected)
        } else {
            Poll::Pending
        }
    }
}
