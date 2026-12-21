//! Direct workspace `tracing` span construction under [`CHAIN_CALL_SPAN_TARGET`], write-only monotonic duration telemetry, and secret-free structured outcome events for [`super::call_chain`].

use std::fmt::Write;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::error::{ChainError, ChainRefusalDetail};

use super::interface::{
    CHAIN_CALL_SPAN_TARGET, ChainCallOutput, ChainCallParams, ChainCallPayload, ChainCallReturn,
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

pub(super) fn build_chain_call_span(
    params: &ChainCallParams,
    payload: &ChainCallPayload<'_>,
) -> tracing::Span {
    let chain_identifier = params.identifier.name();
    let endpoint_ordinal = params.endpoint_ordinal.index();
    let operation = params.plan_params.operation().name();
    match payload.observation_context.stage_idempotency_key() {
        Some(stage_key) => {
            let scope_kind = stage_key.scope_kind().name();
            let correlation_id = encode_lowercase_hex(stage_key.correlation_id());
            let stage_identity_digest = encode_lowercase_hex(stage_key.stage_identity_digest());
            tracing::info_span!(
                target: CHAIN_CALL_SPAN_TARGET,
                "chain_port.call",
                chain_identifier = chain_identifier,
                endpoint_ordinal = endpoint_ordinal,
                operation = operation,
                has_stage_idempotency_key = true,
                scope_kind = scope_kind,
                correlation_id = correlation_id.as_str(),
                stage_identity_digest = stage_identity_digest.as_str(),
            )
        }
        None => {
            let scope_kind = params
                .plan_params
                .observation_correlation_scope()
                .map_or("uncorrelated", ExecutionIdempotencyScopeKind::name);
            tracing::info_span!(
                target: CHAIN_CALL_SPAN_TARGET,
                "chain_port.call",
                chain_identifier = chain_identifier,
                endpoint_ordinal = endpoint_ordinal,
                operation = operation,
                has_stage_idempotency_key = false,
                scope_kind = scope_kind,
                correlation_id = tracing::field::Empty,
                stage_identity_digest = tracing::field::Empty,
            )
        }
    }
}

fn emit_ok_event(duration_micros: u64, output: &ChainCallOutput) {
    tracing::info!(
        target: CHAIN_CALL_SPAN_TARGET,
        outcome = "ok",
        duration_micros = duration_micros,
        operation = output.operation().name(),
        output_slot = output.output_slot().name(),
    );
}

fn emit_err_event(duration_micros: u64, error: &ChainError) {
    let disposition = error.disposition().name();
    let operation = error.operation().name();
    let member = error
        .member()
        .map(crate::ledger_views::ChainIdentifier::name);
    let refusal_kind = error
        .refusal_kind()
        .map(crate::error::ChainRefusalKind::name);
    let receipt_slot = match error.refusal_detail() {
        Some(ChainRefusalDetail::ReceiptFormRefusal { slot, .. }) => Some(slot.slot_name()),
        Some(
            ChainRefusalDetail::UnselectedIdentifier { .. }
            | ChainRefusalDetail::ReplayedFailure { .. }
            | ChainRefusalDetail::LiveLeaseConflict { .. }
            | ChainRefusalDetail::KeyPayloadMismatch { .. }
            | ChainRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
            | ChainRefusalDetail::AccessScopeViolation { .. }
            | ChainRefusalDetail::QuorumVerification(_),
        )
        | None => None,
    };
    let recovery_action = error.recovery_action().name();
    tracing::warn!(
        target: CHAIN_CALL_SPAN_TARGET,
        outcome = "err",
        duration_micros = duration_micros,
        disposition = disposition,
        member = member,
        operation = operation,
        refusal_kind = refusal_kind,
        receipt_slot = receipt_slot,
        recovery_action = recovery_action,
    );
}

pub(super) fn emit_chain_call_outcome_event(duration_micros: u64, outcome: &ChainCallReturn) {
    match outcome {
        Ok(output) => emit_ok_event(duration_micros, output),
        Err(error) => emit_err_event(duration_micros, error),
    }
}
