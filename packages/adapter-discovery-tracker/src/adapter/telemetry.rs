//! Secret-free direct `tracing` span and structured event emitters with zero measured
//! durations for [`super`] (`RO-04`, `RO-05@v2`).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use discovery_port::declaration::{DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier};
use discovery_port::error::{DiscoveryError, DiscoveryErrorCauseKind, DiscoveryRefusalKind};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::error::{TrackerDiscoveryError, TrackerProtocolScheme};
use crate::settings::TrackerDiscoverySettingField;

use super::interface::TRACKER_DISCOVERY_TRACING_TARGET;

pub(super) struct InvocationSpanFields {
    pub(super) idempotency_scope: IdempotencyScopeKind,
    pub(super) output_codec: SwarmCodecKind,
    pub(super) admitted_peer_policy: DiscoveryAdmittedPeerPolicy,
}

pub(super) fn invocation_span(fields: InvocationSpanFields) -> tracing::Span {
    tracing::info_span!(
        target: TRACKER_DISCOVERY_TRACING_TARGET,
        "tracker_discovery_invoke",
        member = DiscoveryIdentifier::Tracker.name(),
        idempotency_scope = fields.idempotency_scope.name(),
        output_codec = fields.output_codec.name(),
        admitted_peer_policy = fields.admitted_peer_policy.name(),
    )
}

pub(super) fn emit_outcome_ok(
    candidate_count: usize,
    effective_limit: usize,
    attempts_completed: u8,
) {
    tracing::info!(
        target: TRACKER_DISCOVERY_TRACING_TARGET,
        outcome = "ok",
        member = DiscoveryIdentifier::Tracker.name(),
        candidate_count = candidate_count,
        effective_limit = effective_limit,
        attempts_completed = attempts_completed,
    );
}

pub(super) fn emit_outcome_refusal_err(err: &DiscoveryError) {
    let refusal_kind = err
        .refusal_kind()
        .map_or("none", DiscoveryRefusalKind::name);
    tracing::warn!(
        target: TRACKER_DISCOVERY_TRACING_TARGET,
        outcome = "err",
        member = DiscoveryIdentifier::Tracker.name(),
        disposition = err.disposition().name(),
        cause_kind = err.cause_kind().name(),
        refusal_kind = refusal_kind,
    );
}

pub(super) fn emit_outcome_tracker_err(err: &TrackerDiscoveryError) {
    let scheme_name = err.scheme().map_or("none", TrackerProtocolScheme::name);
    let endpoint_index = err.endpoint_index().unwrap_or(usize::MAX);
    tracing::warn!(
        target: TRACKER_DISCOVERY_TRACING_TARGET,
        outcome = "err",
        member = DiscoveryIdentifier::Tracker.name(),
        disposition = err.disposition().name(),
        cause_kind = DiscoveryErrorCauseKind::OpaqueMemberSource.name(),
        error_kind = err.kind().name(),
        scheme = scheme_name,
        endpoint_index = endpoint_index,
    );
}

pub(super) fn emit_retry_backoff(
    retry_initial_backoff_millis: u64,
    retry_backoff_ceiling_millis: u64,
    max_retry_attempts: u8,
    attempt_index: u32,
    scheduled_wait_millis: u64,
) {
    tracing::info!(
        target: TRACKER_DISCOVERY_TRACING_TARGET,
        event = "retry_backoff",
        member = DiscoveryIdentifier::Tracker.name(),
        retry_initial_backoff_millis_field =
            TrackerDiscoverySettingField::RetryInitialBackoffMillis.name(),
        retry_initial_backoff_millis = retry_initial_backoff_millis,
        retry_backoff_ceiling_millis_field =
            TrackerDiscoverySettingField::RetryBackoffCeilingMillis.name(),
        retry_backoff_ceiling_millis = retry_backoff_ceiling_millis,
        max_retry_attempts_field = TrackerDiscoverySettingField::MaxRetryAttempts.name(),
        max_retry_attempts = max_retry_attempts,
        attempt_index = attempt_index,
        scheduled_wait_millis = scheduled_wait_millis,
    );
}

pub(super) fn emit_deadline_elapsed(
    scheme: TrackerProtocolScheme,
    endpoint_index: usize,
    call_deadline_millis: u64,
) {
    tracing::warn!(
        target: TRACKER_DISCOVERY_TRACING_TARGET,
        event = "deadline_elapsed",
        member = DiscoveryIdentifier::Tracker.name(),
        setting_field = TrackerDiscoverySettingField::CallDeadlineMillis.name(),
        scheme = scheme.name(),
        endpoint_index = endpoint_index,
        call_deadline_millis = call_deadline_millis,
    );
}

pub(super) fn emit_bound_reached(
    setting_field: TrackerDiscoverySettingField,
    configured_limit: usize,
    observed_count: usize,
) {
    tracing::info!(
        target: TRACKER_DISCOVERY_TRACING_TARGET,
        event = "bound_reached",
        member = DiscoveryIdentifier::Tracker.name(),
        bound_field = setting_field.name(),
        configured_limit = configured_limit,
        observed_count = observed_count,
    );
}
