//! Direct workspace `tracing` span construction, setting-named bound/lapsed-lease events, and secret-free outcome events for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;

use crate::error::FirstFinderStageError;

use super::interface_inputs::{FirstFinderStageReconcileParams, FirstFinderStageReconcilePayload};
use super::interface_outcomes::FirstFinderStageReconcileReport;

pub(super) fn build_reconcile_span(
    params: &FirstFinderStageReconcileParams,
    payload: &FirstFinderStageReconcilePayload,
) -> tracing::Span {
    tracing::info_span!(
        "first_finder_stage_reconcile",
        run_key_scope = payload.run_key().scope_kind().name(),
        run_key_issued_at_unix_millis = payload.run_key().issued_at_unix_millis(),
        stage_member = params.stage_member().name(),
        target_phase = params.phase_action().target_phase().name(),
        lifecycle_action = params.phase_action().lifecycle_action().name(),
        target_kind = payload.target_kind().name(),
        store_namespace = params.store_call_params().plan_params.namespace().as_str(),
    )
}

pub(super) fn emit_lapsed_lease_setting_event(
    lease_duration_millis: u64,
    lapsed_token: FencingToken,
    reclaimed_token: Option<FencingToken>,
    stage_scope: &'static str,
) {
    let reclaimed_seq = reclaimed_token.map(FencingToken::sequence).unwrap_or(0_u64);
    tracing::info!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        lapsed_fencing_token = lapsed_token.sequence(),
        reclaimed_fencing_token = reclaimed_seq,
        stage_scope = stage_scope,
        "first_finder_stage_reconcile observed lapsed lease"
    );
}

pub(super) fn emit_max_records_bound_event(
    max_records_per_pass: u16,
    returned_entries: usize,
    has_next_cursor: bool,
) {
    tracing::info!(
        setting = "reconcile.max_records_per_pass",
        max_records_per_pass = max_records_per_pass,
        returned_entries = returned_entries,
        has_next_cursor = has_next_cursor,
        "first_finder_stage_reconcile reached scan batch ceiling or returned continuation cursor"
    );
}

pub(super) fn emit_success_outcome_event(
    report: &FirstFinderStageReconcileReport,
    duration_millis: u64,
) {
    tracing::info!(
        outcome = "ok",
        duration_millis = duration_millis,
        member_identifier = report.member_identifier.name(),
        target_phase = report.target_phase.name(),
        lifecycle_action = report.lifecycle_action.name(),
        target_kind = report.target_kind.name(),
        total_records = report.records.len(),
        reconciled_count = report.reconciled_count(),
        already_settled_count = report.already_settled_count(),
        skipped_count = report.skipped_count(),
        escalation_required_count = report.escalation_required_count(),
        has_next_cursor = report.next_cursor.is_some(),
        "first_finder_stage_reconcile completed"
    );
}

pub(super) fn emit_error_outcome_event(error: &FirstFinderStageError, duration_millis: u64) {
    let refusal_detail_kind = error
        .refusal_detail()
        .map(|detail| detail.kind().name())
        .unwrap_or("none");
    tracing::warn!(
        outcome = "err",
        duration_millis = duration_millis,
        disposition = error.disposition().name(),
        phase = error.phase().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        cause_kind = error.cause_kind().name(),
        refusal_detail_kind = refusal_detail_kind,
        "first_finder_stage_reconcile failed"
    );
}
