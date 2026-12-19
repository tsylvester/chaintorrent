//! Private `tracing` span and secret-free structured event helpers for [`super::DiscoveryPortSubstitute`] invocations.

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::DiscoveryIdentifier;
use crate::error::{DiscoveryError, DiscoveryRefusalKind};

use super::interface::{DiscoveryOuterEdgeFault, DiscoverySubstituteServiceMode};

const LOWER_HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let hi = byte.checked_shr(4_u32).unwrap_or(0_u8);
        let lo = byte & 0x0F_u8;
        out.push(LOWER_HEX.get(usize::from(hi)).copied().unwrap_or('0'));
        out.push(LOWER_HEX.get(usize::from(lo)).copied().unwrap_or('0'));
    }
    out
}

pub(super) fn build_substitute_port_span(
    member: DiscoveryIdentifier,
    idempotency_key: &StageIdempotencyKey,
) -> tracing::Span {
    let run_correlation_id = encode_lower_hex(idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "discovery_port.substitute.invoke",
        member = member.name(),
        run_correlation_id = %run_correlation_id,
        stage_identity_digest = %stage_identity_digest,
        idempotency_scope = idempotency_key.scope_kind().name(),
        issued_at_unix_millis = idempotency_key.issued_at_unix_millis(),
    )
}

pub(super) fn emit_substitute_refusal_event(
    member: DiscoveryIdentifier,
    branch: &'static str,
    error: &DiscoveryError,
) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_kind = error
        .refusal_kind()
        .map_or("none", DiscoveryRefusalKind::name);
    match error.refusal_detail() {
        Some(detail) => {
            tracing::warn!(
                outcome = "err",
                member = member.name(),
                branch,
                disposition,
                cause_kind,
                refusal_kind,
                refusal_detail = %detail,
                "discovery port substitute refused invocation"
            );
        }
        None => {
            tracing::warn!(
                outcome = "err",
                member = member.name(),
                branch,
                disposition,
                cause_kind,
                refusal_kind,
                "discovery port substitute refused invocation"
            );
        }
    }
}

pub(super) fn emit_substitute_outer_edge_fault_event(
    member: DiscoveryIdentifier,
    fault: DiscoveryOuterEdgeFault,
    invocation_sequence: u64,
) {
    let timeout_setting = match fault {
        DiscoveryOuterEdgeFault::RequestDeadlineElapsed => Some("request_deadline"),
        DiscoveryOuterEdgeFault::TransportUnavailable
        | DiscoveryOuterEdgeFault::RemoteTargetRefusal
        | DiscoveryOuterEdgeFault::RemoteProtocolCorruption => None,
    };
    tracing::warn!(
        outcome = "err",
        member = member.name(),
        service_mode = DiscoverySubstituteServiceMode::OuterEdgeFault.name(),
        fault = fault.name(),
        disposition = fault.disposition().name(),
        invocation_sequence,
        timeout_setting,
        "discovery port substitute injected outer-edge fault"
    );
}

pub(super) struct SubstituteCompletionTelemetryParams {
    pub(super) member: DiscoveryIdentifier,
    pub(super) service_mode: DiscoverySubstituteServiceMode,
    pub(super) invocation_sequence: u64,
    pub(super) seeded_count: usize,
    pub(super) emitted_count: usize,
    pub(super) effective_limit: usize,
    pub(super) member_limit: usize,
    pub(super) stage_limit: usize,
}

pub(super) fn emit_substitute_completion_event(params: SubstituteCompletionTelemetryParams) {
    let reached_bound_setting = if params.seeded_count >= params.effective_limit
        && params.effective_limit > 0
        && params.service_mode == DiscoverySubstituteServiceMode::Available
    {
        if params.member_limit <= params.stage_limit {
            Some("max_candidates_per_query")
        } else {
            Some("max_candidates_per_source")
        }
    } else {
        None
    };
    tracing::info!(
        outcome = "ok",
        member = params.member.name(),
        service_mode = params.service_mode.name(),
        invocation_sequence = params.invocation_sequence,
        seeded_count = params.seeded_count,
        emitted_count = params.emitted_count,
        effective_limit = params.effective_limit,
        reached_bound_setting,
        "discovery port substitute completed invocation"
    );
}
