//! Direct workspace `tracing` span construction, lease-policy event emission, and secret-free exit outcome telemetry for [`super::reconcile_publish_stage`].

use crate::error::PublishStageError;

use super::interface::{
    PublishStageReconcileOutcome, PublishStageReconcileParams, PublishStageReconcilePayload,
};

pub(super) fn build_reconcile_span(
    params: &PublishStageReconcileParams,
    payload: &PublishStageReconcilePayload,
) -> tracing::Span {
    let run_key_scope = payload.execution_context.run_key.scope_kind().name();
    let run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis();
    let stage_id = params.plan_params.operation().name();
    let stage_namespace = params.store_params.plan_params.namespace().as_str();
    let member_identifier = params.identifier.name();
    tracing::info_span!(
        "publish_stage_reconcile",
        run_key_scope = run_key_scope,
        run_key_issued_at_unix_millis = run_key_issued_at_unix_millis,
        stage_id = stage_id,
        stage_namespace = stage_namespace,
        member_identifier = member_identifier,
    )
}

pub(super) fn emit_lease_policy_event(lease_duration_millis: u64, policy_event_kind: &'static str) {
    tracing::info!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        policy_event_kind = policy_event_kind,
        "publish_stage_reconcile lease policy event"
    );
}

pub(super) fn emit_ok_outcome_event(outcome: &PublishStageReconcileOutcome, duration_millis: u64) {
    tracing::info!(
        outcome = "ok",
        resolution_kind = outcome.resolution_kind().name(),
        duration_millis = duration_millis,
        "publish_stage_reconcile completed"
    );
}

pub(super) fn emit_err_outcome_event(error: &PublishStageError, duration_millis: u64) {
    let refusal_detail_kind = match error.refusal_detail() {
        Some(detail) => detail.kind().name(),
        None => "none",
    };
    tracing::warn!(
        outcome = "err",
        disposition = error.disposition().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        refusal_detail_kind = refusal_detail_kind,
        has_member_source = error.has_member_source(),
        duration_millis = duration_millis,
        "publish_stage_reconcile refused or failed"
    );
}
