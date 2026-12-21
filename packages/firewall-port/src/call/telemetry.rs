//! Direct workspace `tracing` span construction and secret-free structured outcome/error telemetry helpers for [`super::invoke_firewall`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};

use crate::declaration::{
    FirewallIdentifier, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPresenceSlotFormDescriptor,
};
use crate::error::{FirewallError, FirewallRefusalKind};
use crate::port::{FirewallInvocationEnvelopeKind, FirewallOutput};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = LOWER_HEX_DIGITS
            .get(usize::from(byte >> 4_u8))
            .copied()
            .unwrap_or(b'0');
        let low = LOWER_HEX_DIGITS
            .get(usize::from(byte & 0x0F_u8))
            .copied()
            .unwrap_or(b'0');
        out.push(char::from(high));
        out.push(char::from(low));
    }
    out
}

const fn output_form_label(form: FirewallOutputFormDescriptor) -> &'static str {
    match form {
        FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. } => "provisional_rule_applied",
        FirewallOutputFormDescriptor::CommittedRuleActive { .. } => "committed_rule_active",
        FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => "observed_rule_status",
        FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => "compensated_rule_removed",
    }
}

pub(super) struct CallSpanInput {
    pub(super) member_identifier: FirewallIdentifier,
    pub(super) stage_operation: FirewallOperationKind,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) envelope_kind: FirewallInvocationEnvelopeKind,
}

pub(super) fn build_call_span(input: CallSpanInput) -> tracing::Span {
    let correlation_id = encode_lower_hex(input.idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(input.idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "firewall_port.call",
        member_identifier = input.member_identifier.name(),
        stage_operation = input.stage_operation.name(),
        idempotency_scope = input.idempotency_key.scope_kind().name(),
        issued_at_unix_millis = input.idempotency_key.issued_at_unix_millis(),
        envelope_kind = input.envelope_kind.name(),
        correlation_id = %correlation_id,
        stage_identity_digest = %stage_identity_digest,
    )
}

pub(super) fn emit_call_success_event(output: &FirewallOutput, elapsed: Duration) {
    let elapsed_micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    let output_form = output_form_label(output.output_form());
    let applied_status = output.applied_status().name();
    let port_mapping_status = output.port_mapping_status().name();
    let consent_trace_disposition = output.consent_trace_disposition().name();
    let settled_fencing_token = output.settled_fencing_token().map(FencingToken::sequence);
    tracing::info!(
        elapsed_micros = elapsed_micros,
        output_form = output_form,
        applied_status = applied_status,
        port_mapping_status = port_mapping_status,
        consent_trace_disposition = consent_trace_disposition,
        settled_fencing_token = settled_fencing_token,
        "firewall family call completed"
    );
}

pub(super) fn emit_call_error_event(error: &FirewallError, elapsed: Duration) {
    let elapsed_micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_kind = error
        .refusal_kind()
        .map_or("none", FirewallRefusalKind::name);
    let refusal_detail = error
        .refusal_detail()
        .map_or_else(|| "none".to_owned(), ToString::to_string);
    let recovery_action = error.recovery_action().name();
    let unconsumed_presence_slot_form = error
        .unconsumed_presence_slot_form()
        .map_or("none", FirewallPresenceSlotFormDescriptor::name);
    tracing::warn!(
        elapsed_micros = elapsed_micros,
        disposition = disposition,
        cause_kind = cause_kind,
        refusal_kind = refusal_kind,
        refusal_detail = %refusal_detail,
        recovery_action = recovery_action,
        unconsumed_presence_slot_form = unconsumed_presence_slot_form,
        "firewall family call refused or failed"
    );
}
