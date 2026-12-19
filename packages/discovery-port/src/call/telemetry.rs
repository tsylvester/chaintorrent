//! Private `tracing` family-call span and secret-free structured event helpers for [`super::call_discovery`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{DiscoveryIdentifier, DiscoveryStagePlanParams};
use crate::error::{DiscoveryError, DiscoveryRefusalKind, NonEmptyDiscoverySourceFailures};

use super::interface::{DiscoveryCallSelection, DiscoveryOutput};

const LOWER_HEX_CHARS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let high_nibble = byte.checked_shr(4_u32).unwrap_or(0_u8);
        let low_nibble = byte & 0x0F_u8;
        encoded.push(
            LOWER_HEX_CHARS
                .get(usize::from(high_nibble))
                .copied()
                .unwrap_or('0'),
        );
        encoded.push(
            LOWER_HEX_CHARS
                .get(usize::from(low_nibble))
                .copied()
                .unwrap_or('0'),
        );
    }
    encoded
}

fn format_member_names<'a, I>(members: I) -> String
where
    I: IntoIterator<Item = &'a DiscoveryIdentifier>,
{
    let mut joined = String::new();
    for &member in members {
        if !joined.is_empty() {
            joined.push(',');
        }
        joined.push_str(member.name());
    }
    joined
}

/// Constructs the family-call `tracing::info_span!` carrying lowercase-hex correlation and stage identity digests, idempotency scope spelling, issue timestamp, selection mode, selected member, configured member spellings, and configured source count with zero `Debug` formatting.
pub(super) fn build_call_span(
    selection: DiscoveryCallSelection,
    stage_plan: &DiscoveryStagePlanParams,
    idempotency_key: &StageIdempotencyKey,
) -> tracing::Span {
    let run_correlation_id = encode_lower_hex(idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(idempotency_key.stage_identity_digest());
    let configured_sources = format_member_names(stage_plan.configured_sources());
    let configured_source_count = stage_plan.configured_sources().len();
    tracing::info_span!(
        "discovery_port.call",
        run_correlation_id = %run_correlation_id,
        stage_identity_digest = %stage_identity_digest,
        idempotency_scope = idempotency_key.scope_kind().name(),
        issued_at_unix_millis = idempotency_key.issued_at_unix_millis(),
        selection_mode = selection.mode_name(),
        selected_member = selection.selected_member().map(DiscoveryIdentifier::name),
        configured_sources = %configured_sources,
        configured_source_count,
    )
}

/// Emits a secret-free structured `tracing::warn!` family-call refusal or failure event inside the active span with zero `Debug` formatting.
pub(super) fn emit_call_error_event(
    error: &DiscoveryError,
    branch: &'static str,
    poll_pass_count: usize,
) {
    let disposition = error.disposition().name();
    let aggregation_policy = error.aggregation_policy().name();
    let cause_kind = error.cause_kind().name();
    let member = error.member().map_or("none", DiscoveryIdentifier::name);
    let refusal_kind = error
        .refusal_kind()
        .map_or("none", DiscoveryRefusalKind::name);
    match error.refusal_detail() {
        Some(detail) => {
            tracing::warn!(
                outcome = "err",
                branch,
                poll_pass_count,
                disposition,
                aggregation_policy,
                cause_kind,
                member,
                refusal_kind,
                refusal_detail = %detail,
                "discovery-port family call failed"
            );
        }
        None => {
            let exhausted_source_count = error
                .exhausted_sources()
                .map_or(0_usize, NonEmptyDiscoverySourceFailures::failure_count);
            tracing::warn!(
                outcome = "err",
                branch,
                poll_pass_count,
                disposition,
                aggregation_policy,
                cause_kind,
                member,
                refusal_kind,
                exhausted_source_count,
                "discovery-port family call failed"
            );
        }
    }
}

/// Emits a secret-free structured `tracing::info!` family-call completion event inside the active span, naming `"max_aggregated_candidates"` when `capacity_dropped_count > 0` or the aggregated ceiling is reached.
pub(super) fn emit_call_completion_event(
    outcome: &DiscoveryOutput,
    max_aggregated_candidates: usize,
    poll_pass_count: usize,
) {
    let succeeded_sources = format_member_names(&outcome.succeeded_sources);
    let isolated_failure_count = outcome
        .isolated_source_failures
        .as_ref()
        .map_or(0_usize, NonEmptyDiscoverySourceFailures::failure_count);
    let admitted_candidate_count = outcome.candidate_peer_set.candidates().len();
    let reached_bound_setting = if outcome.capacity_dropped_count > 0
        || admitted_candidate_count >= max_aggregated_candidates
    {
        Some("max_aggregated_candidates")
    } else {
        None
    };
    let stage_output_form = outcome.candidate_peer_set.output_form();
    tracing::info!(
        outcome = "ok",
        poll_pass_count,
        succeeded_sources = %succeeded_sources,
        succeeded_source_count = outcome.succeeded_sources.len(),
        isolated_failure_count,
        admitted_candidate_count,
        newly_admitted_count = outcome.newly_admitted_count,
        duplicate_count = outcome.duplicate_count,
        capacity_dropped_count = outcome.capacity_dropped_count,
        reached_bound_setting,
        admitted_policy = stage_output_form.admitted_policy().name(),
        scheme_id = stage_output_form.scheme_id().name(),
        output_codec_kind = stage_output_form.codec_kind().name(),
        "discovery-port family call completed"
    );
}
