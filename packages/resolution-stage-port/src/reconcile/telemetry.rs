//! Direct workspace `tracing` span, setting-named event, and secret-free per-entry / pass-level outcome instrumentation for [`super::reconcile_resolution_stage`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use super::interface::{
    ResolutionStageReconcileError, ResolutionStageReconcileOutcomeKind,
    ResolutionStageReconcileParams, ResolutionStageReconcilePayload,
    ResolutionStageReconcileReport, ResolutionStageUnresolvableCause,
};

pub(super) fn build_reconcile_span(
    params: &ResolutionStageReconcileParams,
    payload: &ResolutionStageReconcilePayload,
) -> tracing::Span {
    tracing::info_span!(
        "resolution_stage_reconcile",
        run_key_scope = payload.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.run_key.issued_at_unix_millis(),
        stage_namespace = params
            .idempotency_store_params
            .plan_params
            .namespace()
            .as_str(),
        operating_mode = params.plan_parameters.operating_mode().name(),
        operation_kind = params.plan_parameters.operation_kind().name(),
        member_id = params.member_id.name(),
    )
}

pub(super) fn emit_scan_batch_limit_setting_event(scan_batch_limit: u16, condition: &'static str) {
    tracing::warn!(
        setting = "reconcile.scan_batch_limit",
        scan_batch_limit,
        condition,
        "resolution-stage reconciliation scan batch limit condition"
    );
}

pub(super) fn emit_lease_duration_setting_event(lease_duration_millis: u64) {
    tracing::info!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis,
        "reclaimed lapsed resolution-stage lease for reconciliation"
    );
}

pub(super) fn emit_max_single_use_custody_slots_setting_event(actual_count: usize) {
    tracing::warn!(
        setting = "declaration.max_single_use_custody_slots",
        actual_count,
        "resolution-stage reconciliation single-use custody slot ceiling exceeded"
    );
}

const fn error_reason_name(error: &ResolutionStageReconcileError) -> &'static str {
    match error {
        ResolutionStageReconcileError::IdempotencyStore(_) => "idempotency_store",
        ResolutionStageReconcileError::Acceptance(_) => "acceptance",
        ResolutionStageReconcileError::UnselectedMember { .. } => "unselected_member",
        ResolutionStageReconcileError::ZeroReconciliationTimestamp => {
            "zero_reconciliation_timestamp"
        }
        ResolutionStageReconcileError::OperationNotReconcilable { .. } => {
            "operation_not_reconcilable"
        }
        ResolutionStageReconcileError::ScanBatchLimitOutOfBounds { .. } => {
            "scan_batch_limit_out_of_bounds"
        }
        ResolutionStageReconcileError::ExpectedOutcomeFormUnsupported { .. } => {
            "expected_outcome_form_unsupported"
        }
        ResolutionStageReconcileError::OutcomeRecordVersionBelowMinimum { .. } => {
            "outcome_record_version_below_minimum"
        }
        ResolutionStageReconcileError::CustodiedSlotCountExceedsMaximum { .. } => {
            "custodied_slot_count_exceeds_maximum"
        }
        ResolutionStageReconcileError::IncompatibleCustodiedSlot { .. } => {
            "incompatible_custodied_slot"
        }
        ResolutionStageReconcileError::UnexpectedStoreOutput { .. } => "unexpected_store_output",
        ResolutionStageReconcileError::UnexpectedLapsedRecordTable { .. } => {
            "unexpected_lapsed_record_table"
        }
    }
}

const fn unresolvable_cause_name(cause: &ResolutionStageUnresolvableCause) -> &'static str {
    match cause {
        ResolutionStageUnresolvableCause::IdempotencyStore(_) => "idempotency_store",
        ResolutionStageUnresolvableCause::ResolutionStage(_) => "resolution_stage",
        ResolutionStageUnresolvableCause::IdempotencyPrimitive(_) => "idempotency_primitive",
        ResolutionStageUnresolvableCause::IdempotencyStoreDeclaration(_) => {
            "idempotency_store_declaration"
        }
        ResolutionStageUnresolvableCause::StageDeclaration(_) => "stage_declaration",
        ResolutionStageUnresolvableCause::DeploymentIdentity(_) => "deployment_identity",
        ResolutionStageUnresolvableCause::UnexpectedStageOutputForm { .. } => {
            "unexpected_stage_output_form"
        }
        ResolutionStageUnresolvableCause::UnexpectedStoreOutput { .. } => "unexpected_store_output",
        ResolutionStageUnresolvableCause::IncompatibleCustodiedSlot { .. } => {
            "incompatible_custodied_slot"
        }
        ResolutionStageUnresolvableCause::CustodiedSlotCountMismatch { .. } => {
            "custodied_slot_count_mismatch"
        }
        ResolutionStageUnresolvableCause::CustodiedSlotFormMismatch { .. } => {
            "custodied_slot_form_mismatch"
        }
        ResolutionStageUnresolvableCause::TimestampPrecedesKeyIssue { .. } => {
            "timestamp_precedes_key_issue"
        }
        ResolutionStageUnresolvableCause::TimestampPrecedesObservation { .. } => {
            "timestamp_precedes_observation"
        }
    }
}

pub(super) fn emit_entry_outcome_event(
    stage_key: ExecutionStageIdempotencyKey,
    outcome_kind: ResolutionStageReconcileOutcomeKind,
    duration_millis: u64,
) {
    tracing::info!(
        stage_key_scope = stage_key.scope_kind().name(),
        stage_key_issued_at_unix_millis = stage_key.issued_at_unix_millis(),
        outcome = outcome_kind.name(),
        requires_operator_escalation = outcome_kind.requires_operator_escalation(),
        duration_millis,
        "resolution-stage reconciliation entry outcome"
    );
}

pub(super) fn emit_entry_escalation_event(
    stage_key: ExecutionStageIdempotencyKey,
    cause: &ResolutionStageUnresolvableCause,
    duration_millis: u64,
) {
    tracing::warn!(
        stage_key_scope = stage_key.scope_kind().name(),
        stage_key_issued_at_unix_millis = stage_key.issued_at_unix_millis(),
        outcome = ResolutionStageReconcileOutcomeKind::UnresolvableForEscalation.name(),
        cause = unresolvable_cause_name(cause),
        requires_operator_escalation = true,
        duration_millis,
        "resolution-stage reconciliation entry flagged for operator escalation"
    );
}

pub(super) fn emit_pass_outcome_event(
    report: &ResolutionStageReconcileReport,
    reconciled_at_unix_millis: u64,
) {
    let duration_millis = report
        .observed_at_unix_millis
        .saturating_sub(reconciled_at_unix_millis);
    tracing::info!(
        operating_mode = report.operating_mode.name(),
        operation_kind = report.operation_kind.name(),
        member_id = report.member_id.name(),
        entry_count = report.entries.len(),
        settled_output_count = report.settled_output_count(),
        settled_observed_failure_count = report.settled_observed_failure_count(),
        already_settled_count = report.already_settled_count(),
        deferred_count = report.deferred_count(),
        unresolvable_count = report.unresolvable_count(),
        has_unresolvable_entries = report.has_unresolvable_entries(),
        duration_millis,
        "resolution-stage reconciliation pass completed"
    );
}

pub(super) fn emit_pass_error_event(
    params: &ResolutionStageReconcileParams,
    error: &ResolutionStageReconcileError,
    duration_millis: u64,
) {
    tracing::warn!(
        operating_mode = params.plan_parameters.operating_mode().name(),
        operation_kind = params.plan_parameters.operation_kind().name(),
        member_id = params.member_id.name(),
        error_reason = error_reason_name(error),
        duration_millis,
        "resolution-stage reconciliation pass failed"
    );
}
