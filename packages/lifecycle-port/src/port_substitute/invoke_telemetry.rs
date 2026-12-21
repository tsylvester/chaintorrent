//! Secret-free `tracing` span construction, structured outcome events, and setting-named telemetry helpers for [`super::LifecyclePortSubstitute`].

use std::fmt::{Display, Formatter};
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{LifecycleIdentifier, LifecycleOperationKind};
use crate::error::{LifecycleError, LifecycleRefusalDetail};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = LOWER_HEX_DIGITS
            .get(usize::from(byte >> 4_u8))
            .copied()
            .unwrap_or(b'0');
        let low = LOWER_HEX_DIGITS
            .get(usize::from(byte & 0x0F_u8))
            .copied()
            .unwrap_or(b'0');
        encoded.push(char::from(high));
        encoded.push(char::from(low));
    }
    encoded
}

fn elapsed_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

struct OptionalRefusalDetailDisplay<'a>(Option<&'a LifecycleRefusalDetail>);

impl Display for OptionalRefusalDetailDisplay<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(detail) => Display::fmt(detail, f),
            None => f.write_str("none"),
        }
    }
}

pub(super) fn make_invoke_span(
    member: LifecycleIdentifier,
    operation: LifecycleOperationKind,
    key: ExecutionStageIdempotencyKey,
) -> tracing::Span {
    let correlation_id = encode_lowercase_hex(key.correlation_id());
    let stage_id = encode_lowercase_hex(key.stage_identity_digest());
    tracing::info_span!(
        "lifecycle_substitute_invoke",
        correlation_id = %correlation_id,
        stage_id = %stage_id,
        member = member.name(),
        operation = operation.name(),
        execution_scope = key.execution_scope_kind().name(),
        issued_at_unix_millis = key.issued_at_unix_millis(),
    )
}

pub(super) fn emit_deadline_setting_event(
    operation: LifecycleOperationKind,
    configured_deadline_millis: u64,
) {
    tracing::warn!(
        setting = "lifecycle.configured_deadline_millis",
        operation = operation.name(),
        configured_deadline_millis = configured_deadline_millis,
        "lifecycle substitute configured deadline ceiling exceeded"
    );
}

pub(super) fn emit_lease_ttl_setting_event(
    operation: LifecycleOperationKind,
    lease_expires_at_unix_millis: u64,
    observed_at_unix_millis: u64,
) {
    tracing::info!(
        setting = "lifecycle.lease_ttl_millis",
        operation = operation.name(),
        lease_expires_at_unix_millis = lease_expires_at_unix_millis,
        observed_at_unix_millis = observed_at_unix_millis,
        "lifecycle substitute observed single-instance lock TTL expiry"
    );
}

pub(super) fn emit_substitute_success_event(started_at: Instant) {
    let duration_micros = elapsed_micros(started_at);
    tracing::info!(
        duration_micros = duration_micros,
        outcome = "ok",
        "lifecycle substitute invoke succeeded"
    );
}

pub(super) fn emit_substitute_error_event(error: &LifecycleError, started_at: Instant) {
    let duration_micros = elapsed_micros(started_at);
    let disposition = error.disposition().name();
    let refusal_detail = OptionalRefusalDetailDisplay(error.refusal_detail());
    tracing::warn!(
        duration_micros = duration_micros,
        outcome = "err",
        disposition = disposition,
        refusal_detail = %refusal_detail,
        "lifecycle substitute invoke failed"
    );
}
