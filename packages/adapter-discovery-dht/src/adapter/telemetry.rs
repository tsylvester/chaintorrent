//! Secret-free direct `tracing` span and structured event emitters with zero measured
//! durations for [`super`] (`RO-04`, `RO-05@v2`).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use discovery_port::declaration::{DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier};
use discovery_port::error::{DiscoveryError, DiscoveryErrorCauseKind, DiscoveryRefusalKind};
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::error::DhtDiscoveryError;
use crate::settings::{DhtDiscoverySettingField, DhtUdpBindScope};

use super::interface::DHT_DISCOVERY_TRACING_TARGET;

pub(super) struct InvocationSpanFields {
    pub(super) idempotency_scope: IdempotencyScopeKind,
    pub(super) udp_bind_scope: DhtUdpBindScope,
    pub(super) output_codec: SwarmCodecKind,
    pub(super) admitted_peer_policy: DiscoveryAdmittedPeerPolicy,
}

pub(super) fn invocation_span(fields: InvocationSpanFields) -> tracing::Span {
    tracing::info_span!(
        target: DHT_DISCOVERY_TRACING_TARGET,
        "dht_discovery_invoke",
        member = DiscoveryIdentifier::Dht.name(),
        idempotency_scope = fields.idempotency_scope.name(),
        udp_bind_scope = fields.udp_bind_scope.name(),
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
        target: DHT_DISCOVERY_TRACING_TARGET,
        outcome = "ok",
        member = DiscoveryIdentifier::Dht.name(),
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
        target: DHT_DISCOVERY_TRACING_TARGET,
        outcome = "err",
        member = DiscoveryIdentifier::Dht.name(),
        disposition = err.disposition().name(),
        cause_kind = err.cause_kind().name(),
        refusal_kind = refusal_kind,
    );
}

pub(super) fn emit_outcome_dht_err(err: &DhtDiscoveryError) {
    tracing::warn!(
        target: DHT_DISCOVERY_TRACING_TARGET,
        outcome = "err",
        member = DiscoveryIdentifier::Dht.name(),
        disposition = err.disposition().name(),
        cause_kind = DiscoveryErrorCauseKind::OpaqueMemberSource.name(),
        failure_kind = err.kind().name(),
        recovery_action = err.recovery_action().name(),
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
        target: DHT_DISCOVERY_TRACING_TARGET,
        event = "retry_backoff",
        member = DiscoveryIdentifier::Dht.name(),
        retry_initial_backoff_millis_field =
            DhtDiscoverySettingField::RetryInitialBackoffMillis.name(),
        retry_initial_backoff_millis = retry_initial_backoff_millis,
        retry_backoff_ceiling_millis_field =
            DhtDiscoverySettingField::RetryBackoffCeilingMillis.name(),
        retry_backoff_ceiling_millis = retry_backoff_ceiling_millis,
        max_retry_attempts_field = DhtDiscoverySettingField::MaxRetryAttempts.name(),
        max_retry_attempts = max_retry_attempts,
        attempt_index = attempt_index,
        scheduled_wait_millis = scheduled_wait_millis,
    );
}

pub(super) fn emit_deadline_elapsed(call_deadline_millis: u64, attempts_completed: u8) {
    tracing::warn!(
        target: DHT_DISCOVERY_TRACING_TARGET,
        event = "deadline_elapsed",
        member = DiscoveryIdentifier::Dht.name(),
        setting_field = DhtDiscoverySettingField::CallDeadlineMillis.name(),
        call_deadline_millis = call_deadline_millis,
        attempts_completed = attempts_completed,
    );
}

pub(super) fn emit_bound_reached(
    setting_field: DhtDiscoverySettingField,
    configured_limit: usize,
    observed_count: usize,
) {
    tracing::info!(
        target: DHT_DISCOVERY_TRACING_TARGET,
        event = "bound_reached",
        member = DiscoveryIdentifier::Dht.name(),
        bound_field = setting_field.name(),
        configured_limit = configured_limit,
        observed_count = observed_count,
    );
}
