//! Direct secret-free `tracing` spans and structured operational events for [`super`]
//! (`RO-04`, `RO-05@v2`, zero measured durations, zero raw packet bytes).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use discovery_port::declaration::{DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier};
use discovery_port::error::DiscoveryError;
use protocol_products::swarm_locators::SwarmCodecKind;

use crate::error::LocalDiscoveryError;
use crate::settings::{LocalDiscoverySettingField, LocalInterfaceScope};

use super::interface::LOCAL_DISCOVERY_TRACING_TARGET;

pub(super) struct InvokeSpanParams {
    pub(super) idempotency_scope: IdempotencyScopeKind,
    pub(super) interface_scope: LocalInterfaceScope,
    pub(super) output_codec: SwarmCodecKind,
    pub(super) admitted_peer_policy: DiscoveryAdmittedPeerPolicy,
}

pub(super) fn create_invoke_span(params: InvokeSpanParams) -> tracing::Span {
    tracing::info_span!(
        target: LOCAL_DISCOVERY_TRACING_TARGET,
        "local_discovery.invoke",
        member = DiscoveryIdentifier::Local.name(),
        idempotency_scope = params.idempotency_scope.name(),
        interface_scope = params.interface_scope.name(),
        output_codec = params.output_codec.name(),
        admitted_peer_policy = params.admitted_peer_policy.name(),
    )
}

pub(super) fn emit_outcome_ok(
    candidate_count: usize,
    effective_limit: usize,
    attempts_completed: u8,
) {
    tracing::info!(
        target: LOCAL_DISCOVERY_TRACING_TARGET,
        outcome = "ok",
        member = DiscoveryIdentifier::Local.name(),
        candidate_count = candidate_count,
        effective_limit = effective_limit,
        attempts_completed = attempts_completed,
        "local discovery completed",
    );
}

pub(super) fn emit_outcome_err(error: &DiscoveryError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    if let Some(refusal_detail) = error.refusal_detail() {
        tracing::warn!(
            target: LOCAL_DISCOVERY_TRACING_TARGET,
            outcome = "err",
            member = DiscoveryIdentifier::Local.name(),
            disposition = disposition,
            cause_kind = cause_kind,
            refusal_kind = refusal_detail.kind().name(),
            "local discovery refused",
        );
    } else if let Some(local_err) = error.downcast_member_source::<LocalDiscoveryError>() {
        tracing::warn!(
            target: LOCAL_DISCOVERY_TRACING_TARGET,
            outcome = "err",
            member = DiscoveryIdentifier::Local.name(),
            disposition = disposition,
            cause_kind = cause_kind,
            failure_kind = local_err.kind().name(),
            recovery_action = local_err.recovery_action().name(),
            "local discovery failed",
        );
    } else {
        tracing::warn!(
            target: LOCAL_DISCOVERY_TRACING_TARGET,
            outcome = "err",
            member = DiscoveryIdentifier::Local.name(),
            disposition = disposition,
            cause_kind = cause_kind,
            "local discovery failed",
        );
    }
}

pub(super) struct RetryBackoffEventParams {
    pub(super) initial_backoff_millis: u64,
    pub(super) backoff_ceiling_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) attempt_index: u8,
    pub(super) scheduled_wait_millis: u64,
}

pub(super) fn emit_retry_backoff(params: RetryBackoffEventParams) {
    tracing::info!(
        target: LOCAL_DISCOVERY_TRACING_TARGET,
        event_kind = "retry_backoff",
        member = DiscoveryIdentifier::Local.name(),
        setting_initial_backoff = LocalDiscoverySettingField::RetryInitialBackoffMillis.name(),
        setting_backoff_ceiling = LocalDiscoverySettingField::RetryBackoffCeilingMillis.name(),
        setting_max_retry_attempts = LocalDiscoverySettingField::MaxRetryAttempts.name(),
        retry_initial_backoff_millis = params.initial_backoff_millis,
        retry_backoff_ceiling_millis = params.backoff_ceiling_millis,
        max_retry_attempts = params.max_retry_attempts,
        attempt_index = params.attempt_index,
        scheduled_wait_millis = params.scheduled_wait_millis,
        "local discovery scheduling retry backoff",
    );
}

pub(super) fn emit_deadline_elapsed(call_deadline_millis: u64, attempts_completed: u8) {
    tracing::warn!(
        target: LOCAL_DISCOVERY_TRACING_TARGET,
        event_kind = "deadline_elapsed",
        member = DiscoveryIdentifier::Local.name(),
        setting = LocalDiscoverySettingField::CallDeadlineMillis.name(),
        call_deadline_millis = call_deadline_millis,
        attempts_completed = attempts_completed,
        "local discovery call deadline expired",
    );
}

pub(super) fn emit_candidate_bound_reached(
    max_candidates_per_query: usize,
    effective_limit: usize,
) {
    tracing::info!(
        target: LOCAL_DISCOVERY_TRACING_TARGET,
        event_kind = "bound_reached",
        member = DiscoveryIdentifier::Local.name(),
        setting = LocalDiscoverySettingField::MaxCandidatesPerQuery.name(),
        max_candidates_per_query = max_candidates_per_query,
        effective_limit = effective_limit,
        "local discovery candidate bound reached",
    );
}
