//! Direct secret-free `tracing` span and structured event helpers for [`super`] (`RO-04`, `RO-05@v2`, `XA-04@v2`; zero measured durations).

use firewall_port::declaration::FirewallOperationKind;
use firewall_port::error::{FirewallCauseKind, FirewallError};
use firewall_port::port::FirewallOutput;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    IdempotencyStoreFamilyReturn, call_idempotency_store,
};
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalKind};
use tracing::Instrument;

use crate::declaration::WINDOWS_FIREWALL_IDENTIFIER;
use crate::error::WindowsFirewallError;
use crate::settings::WindowsFirewallSettingsField;

use super::interface::WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET;

pub(super) fn emit_outcome_ok(
    operation: FirewallOperationKind,
    output: &FirewallOutput,
    replayed: bool,
) {
    tracing::info!(
        target: WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
        event = "windows_firewall.outcome",
        outcome = "ok",
        member = WINDOWS_FIREWALL_IDENTIFIER.name(),
        operation = operation.name(),
        applied_status = output.applied_status().name(),
        port_mapping_status = output.port_mapping_status().name(),
        consent_trace = output.consent_trace_disposition().name(),
        replayed,
        "windows_firewall.outcome"
    );
}

pub(super) fn emit_outcome_err(operation: FirewallOperationKind, error: &FirewallError) {
    let cause_kind = match error.cause_kind() {
        FirewallCauseKind::MemberSource => error
            .downcast_member_source::<WindowsFirewallError>()
            .map_or(FirewallCauseKind::MemberSource.name(), |win_err| {
                win_err.cause_kind().name()
            }),
        FirewallCauseKind::RefusalDetail => FirewallCauseKind::RefusalDetail.name(),
    };
    let refusal_kind = error.refusal_kind().map_or("none", |kind| kind.name());
    let recovery_action = error
        .downcast_member_source::<WindowsFirewallError>()
        .map_or_else(
            || error.recovery_action(),
            WindowsFirewallError::recovery_action,
        );
    let unconsumed_presence_form = error
        .unconsumed_presence_active_form()
        .map_or("none", |form| form.name());

    tracing::warn!(
        target: WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
        event = "windows_firewall.outcome",
        outcome = "err",
        member = WINDOWS_FIREWALL_IDENTIFIER.name(),
        operation = operation.name(),
        disposition = error.disposition().name(),
        cause_kind,
        refusal_kind,
        recovery_action = recovery_action.name(),
        unconsumed_presence_form,
        "windows_firewall.outcome"
    );
}

pub(super) fn emit_deadline_elapsed(
    call_deadline_millis: u64,
    operation: FirewallOperationKind,
    phase: &'static str,
) {
    tracing::warn!(
        target: WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
        event = "windows_firewall.deadline_elapsed",
        setting = WindowsFirewallSettingsField::CallDeadlineMillis.name(),
        call_deadline_millis,
        operation = operation.name(),
        phase,
        "windows_firewall.deadline_elapsed"
    );
}

pub(super) fn emit_lease_boundary_if_applicable(
    store_error: &IdempotencyStoreError,
    lease_duration_millis: u64,
    operation: FirewallOperationKind,
) {
    let Some(refusal_kind) = store_error.refusal_kind() else {
        return;
    };
    if matches!(
        refusal_kind,
        IdempotencyStoreRefusalKind::LiveLeaseConflict
            | IdempotencyStoreRefusalKind::LeaseLapsed
            | IdempotencyStoreRefusalKind::SupersededFencingToken
    ) {
        tracing::warn!(
            target: WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
            event = "windows_firewall.lease_boundary",
            refusal_kind = refusal_kind.name(),
            lease_duration_millis,
            operation = operation.name(),
            "windows_firewall.lease_boundary"
        );
    }
}

pub(super) async fn call_store_instrumented(
    deps: &IdempotencyStoreCallDeps,
    params: IdempotencyStoreCallParams,
    payload: IdempotencyStoreCallPayload,
) -> IdempotencyStoreFamilyReturn {
    let store_member = params.identifier.name();
    let store_operation = payload.operation_slots.operation_kind().name();
    let key_scope = payload.execution_context.run_key.scope_kind().name();
    let span = tracing::info_span!(
        target: WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
        "windows_firewall.idempotency_store_call",
        store_member,
        store_operation,
        key_scope,
    );
    call_idempotency_store(deps, params, payload)
        .instrument(span)
        .await
}
