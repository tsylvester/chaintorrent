//! Direct secret-free `tracing` span and structured event emission for [`super`] (`RO-04`, `RO-05@v2`; zero measured durations).

use firewall_port::declaration::{FirewallFinalityMode, FirewallStageEffectMode};
use firewall_port::error::{FirewallDispositionNarrowing, FirewallError};
use firewall_port::port::{FirewallOutput, FirewallPortParams, FirewallPortPayload};
use tracing::Span;

use crate::declaration::LINUX_FIREWALL_IDENTIFIER;
use crate::error::LinuxFirewallError;

use super::interface::{LINUX_FIREWALL_TELEMETRY_TARGET, LinuxFirewallAdapter};

const fn effect_mode_name(effect_mode: FirewallStageEffectMode) -> &'static str {
    match effect_mode.finality_mode() {
        None => "read_only_inspection",
        Some(finality) => match finality {
            FirewallFinalityMode::Compensable => FirewallFinalityMode::Compensable.name(),
            FirewallFinalityMode::Resumable => FirewallFinalityMode::Resumable.name(),
        },
    }
}

pub(super) fn create_invoke_span(
    adapter: &LinuxFirewallAdapter,
    params: &FirewallPortParams,
    payload: &FirewallPortPayload,
) -> Span {
    tracing::info_span!(
        target: LINUX_FIREWALL_TELEMETRY_TARGET,
        "linux_firewall.invoke",
        member_identifier = LINUX_FIREWALL_IDENTIFIER.name(),
        backend = adapter.backend().name(),
        chain_name = adapter.settings().chain_name().as_str(),
        operation = params.operation_kind().name(),
        effect_mode = effect_mode_name(params.effect_mode()),
        lease_mode = params.lease_context().mode().name(),
        envelope_kind = payload.envelope.kind().name(),
        idempotency_scope = payload.idempotency_key.scope_kind().name(),
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
    )
}

pub(super) fn emit_outcome_ok(output: &FirewallOutput) {
    tracing::info!(
        target: LINUX_FIREWALL_TELEMETRY_TARGET,
        outcome = "ok",
        applied_status = output.applied_status().name(),
        port_mapping_status = output.port_mapping_status().name(),
        consent_trace_disposition = output.consent_trace_disposition().name(),
        has_settled_fencing_token = output.settled_fencing_token().is_some(),
        rule_label = output.rule_label().as_str(),
        "linux firewall operation succeeded",
    );
}

pub(super) fn emit_outcome_err(error: &FirewallError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let recovery_action = error.recovery_action().name();
    let refusal_kind = error.refusal_kind().map(|k| k.name());
    let summary = error
        .downcast_member_source::<LinuxFirewallError>()
        .map(LinuxFirewallError::instrumentation_summary);
    let failure_kind = summary.map(|s| s.failure_kind.name());
    let os_backend = summary
        .and_then(|s| s.os_detail)
        .map(|d| d.backend().name());
    let os_category = summary
        .and_then(|s| s.os_detail)
        .map(|d| d.category().name());
    let store_operation_kind = summary
        .and_then(|s| s.store_operation_kind)
        .map(|k| k.name());
    let store_refusal_kind = summary.and_then(|s| s.store_refusal_kind).map(|k| k.name());
    let store_observed_fact_kind = summary
        .and_then(|s| s.store_observed_fact_kind)
        .map(|k| k.name());
    let unconsumed_presence_form = error.unconsumed_presence_active_form().map(|f| f.name());

    match error.disposition().into_narrowing() {
        FirewallDispositionNarrowing::PreEffect(_) => {
            tracing::warn!(
                target: LINUX_FIREWALL_TELEMETRY_TARGET,
                outcome = "err",
                disposition = disposition,
                cause_kind = cause_kind,
                recovery_action = recovery_action,
                refusal_kind = refusal_kind,
                failure_kind = failure_kind,
                os_backend = os_backend,
                os_category = os_category,
                store_operation_kind = store_operation_kind,
                store_refusal_kind = store_refusal_kind,
                store_observed_fact_kind = store_observed_fact_kind,
                unconsumed_presence_form = unconsumed_presence_form,
                "linux firewall operation refused or failed pre-effect",
            );
        }
        FirewallDispositionNarrowing::PostCustody(_) => {
            tracing::error!(
                target: LINUX_FIREWALL_TELEMETRY_TARGET,
                outcome = "err",
                disposition = disposition,
                cause_kind = cause_kind,
                recovery_action = recovery_action,
                refusal_kind = refusal_kind,
                failure_kind = failure_kind,
                os_backend = os_backend,
                os_category = os_category,
                store_operation_kind = store_operation_kind,
                store_refusal_kind = store_refusal_kind,
                store_observed_fact_kind = store_observed_fact_kind,
                unconsumed_presence_form = unconsumed_presence_form,
                "linux firewall operation failed post-custody",
            );
        }
    }
}

pub(super) fn emit_call_deadline_elapsed(call_deadline_millis: u64) {
    tracing::warn!(
        target: LINUX_FIREWALL_TELEMETRY_TARGET,
        governing_setting = "call_deadline_millis",
        call_deadline_millis = call_deadline_millis,
        "linux firewall call deadline elapsed",
    );
}

pub(super) fn emit_lease_lapsed(lease_duration_millis: u64) {
    tracing::warn!(
        target: LINUX_FIREWALL_TELEMETRY_TARGET,
        governing_setting = "lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        "linux firewall idempotency lease lapsed",
    );
}
