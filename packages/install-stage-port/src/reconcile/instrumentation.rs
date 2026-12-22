//! Direct workspace `tracing` span construction, outcome event emission, and governing-setting bound events (`"checkpoint_lease_ttl_millis"`, `"max_scan_batch_records"`) for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::declaration::{InstallOperationKind, InstallStageIdentifier};

use super::interface::{
    InstallStageReconcileError, InstallStageReconcileMode, InstallStageReconcileOutcome,
    InstallStageReconcileParams, InstallStageReconcilePayload,
};

pub(super) fn make_reconcile_span(
    params: &InstallStageReconcileParams,
    payload: &InstallStageReconcilePayload,
) -> tracing::Span {
    tracing::info_span!(
        "install_stage_reconcile",
        run_key_scope = payload.execution_context.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis(),
        stage_namespace = params.store_call_params.plan_params.namespace().as_str(),
        stage_operation = params
            .stage_acceptance_params
            .stage_params
            .operation()
            .name(),
        member_identifier = params.member_id.name(),
        reconcile_mode = payload.target.mode().name(),
    )
}

pub(super) fn emit_lease_reclaimed_setting_event(
    checkpoint_lease_ttl_millis: u64,
    previous_lapsed_token: FencingToken,
    active_fencing_token: FencingToken,
) {
    tracing::info!(
        setting = "checkpoint_lease_ttl_millis",
        checkpoint_lease_ttl_millis,
        previous_lapsed_token = previous_lapsed_token.sequence(),
        active_fencing_token = active_fencing_token.sequence(),
        "install_stage_reconcile_lapsed_lease_reclaimed"
    );
}

pub(super) fn emit_retryable_failure_setting_event(
    checkpoint_lease_ttl_millis: u64,
    reclaimed_fencing_token: FencingToken,
    disposition: &'static str,
) {
    tracing::warn!(
        setting = "checkpoint_lease_ttl_millis",
        checkpoint_lease_ttl_millis,
        reclaimed_fencing_token = reclaimed_fencing_token.sequence(),
        stage_disposition = disposition,
        "install_stage_reconcile_retryable_failure"
    );
}

pub(super) fn emit_scan_batch_bound_event(
    batch_limit: u16,
    returned_entries: usize,
    has_next_cursor: bool,
) {
    tracing::info!(
        setting = "max_scan_batch_records",
        batch_limit,
        returned_entries,
        has_next_cursor,
        "install_stage_reconcile_scan_batch_bound_reached"
    );
}

pub(super) fn emit_success_outcome_event(
    outcome: &InstallStageReconcileOutcome,
    call_started_at_unix_millis: u64,
) {
    let duration_millis = outcome
        .observed_at_unix_millis
        .unwrap_or(0_u64)
        .saturating_sub(call_started_at_unix_millis);
    tracing::info!(
        outcome = "ok",
        duration_millis,
        member_identifier = outcome.member_id.name(),
        stage_operation = outcome.operation.name(),
        stage_namespace = outcome.namespace.as_str(),
        reconcile_mode = outcome.mode.name(),
        entry_count = outcome.entries.len(),
        settled_count = outcome.settled_count(),
        escalation_needed_count = outcome.escalation_needed_count(),
        retryable_failure_count = outcome.retryable_failure_count(),
        has_next_cursor = outcome.next_cursor.is_some(),
        "install_stage_reconcile completed"
    );
}

pub(super) fn emit_error_outcome_event(
    member_id: InstallStageIdentifier,
    operation: InstallOperationKind,
    namespace: &str,
    mode: InstallStageReconcileMode,
    error: &InstallStageReconcileError,
    duration_millis: u64,
) {
    tracing::warn!(
        outcome = "err",
        duration_millis,
        member_identifier = member_id.name(),
        stage_operation = operation.name(),
        stage_namespace = namespace,
        reconcile_mode = mode.name(),
        error_kind = error.kind_name(),
        "install_stage_reconcile failed"
    );
}
