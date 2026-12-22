//! Direct workspace `tracing` span/event instrumentation and deterministic saturating duration helpers for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use idempotency_store_port::error::{IdempotencyStoreError, IdempotencyStoreRefusalDetail};
use tracing::{Span, info, info_span, warn};

use crate::error::{IdentityStageFailedCapability, IdentityStageRecoveryAction};

use super::interface::{
    IdentityStageEscalationReason, IdentityStageReconcileError, IdentityStageReconcileParams,
    IdentityStageReconcilePayload, IdentityStageReconcileReport,
};

pub(super) const SETTING_MAX_LAPSED_RECORDS_PER_PASS: &str = "max_lapsed_records_per_pass";
pub(super) const SETTING_LEASE_DURATION_MILLIS: &str = "timing_policy.lease_duration_millis";
pub(super) const SETTING_MAX_SCAN_BATCH_RECORDS: &str = "declaration.max_scan_batch_records";

pub(super) fn create_reconcile_span(
    params: &IdentityStageReconcileParams,
    payload: &IdentityStageReconcilePayload,
) -> Span {
    info_span!(
        "identity_stage_reconcile",
        run_key_scope = payload.execution_context.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis(),
        stage_namespace = params.store_plan_params.namespace().as_str(),
        operation = params.identity_stage_plan_params.operation_kind().name(),
        chain_forms = params.identity_stage_plan_params.chain_forms().name(),
        identity_stage_member = params.identity_stage_identifier.name(),
        store_member = params.store_identifier.name(),
    )
}

pub(super) fn store_error_duration_millis(
    store_error: &IdempotencyStoreError,
    call_started_at_unix_millis: u64,
) -> u64 {
    match store_error.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::LeaseLapsed(ctx)) => ctx
            .observed_at_unix_millis()
            .saturating_sub(call_started_at_unix_millis),
        Some(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
            | IdempotencyStoreRefusalDetail::ReplayedFailure(_),
        )
        | None => 0_u64,
    }
}

pub(super) fn emit_scan_batch_limit_bound_event(
    requested_records: u16,
    min_records: u16,
    max_records: u16,
) {
    warn!(
        setting = SETTING_MAX_LAPSED_RECORDS_PER_PASS,
        requested_records = u64::from(requested_records),
        min_records = u64::from(min_records),
        max_records = u64::from(max_records),
        "reconcile scan batch limit outside declared bounds"
    );
}

pub(super) fn emit_lapsed_lease_observed_event(
    lapsed_fencing_token: FencingToken,
    lease_expires_at_unix_millis: u64,
    observed_at_unix_millis: u64,
) {
    info!(
        setting = SETTING_LEASE_DURATION_MILLIS,
        lapsed_fencing_token = lapsed_fencing_token.sequence(),
        lease_expires_at_unix_millis,
        observed_at_unix_millis,
        "processing lapsed identity-stage lease"
    );
}

pub(super) fn emit_live_lease_conflict_deferred_event(
    lapsed_fencing_token: FencingToken,
    lease_expires_at_unix_millis: u64,
) {
    info!(
        setting = SETTING_LEASE_DURATION_MILLIS,
        lapsed_fencing_token = lapsed_fencing_token.sequence(),
        lease_expires_at_unix_millis,
        "deferring lapsed lease after concurrent reclamation under newer fencing token"
    );
}

pub(super) fn emit_cursor_pagination_bound_event(
    scanned_count: usize,
    max_lapsed_records_per_pass: u16,
) {
    info!(
        setting = SETTING_MAX_SCAN_BATCH_RECORDS,
        scanned_count = u64::try_from(scanned_count).unwrap_or(u64::MAX),
        max_lapsed_records_per_pass = u64::from(max_lapsed_records_per_pass),
        "additional lapsed identity-stage records remain beyond pass batch ceiling"
    );
}

pub(super) fn emit_entry_escalation_event(
    reason: IdentityStageEscalationReason,
    failed_capability: IdentityStageFailedCapability,
    recovery_action: IdentityStageRecoveryAction,
    lapsed_fencing_token: FencingToken,
) {
    warn!(
        escalation_reason = reason.name(),
        failed_capability = failed_capability.name(),
        recovery_action = recovery_action.name(),
        lapsed_fencing_token = lapsed_fencing_token.sequence(),
        "lapsed identity-stage lease escalated for operator review"
    );
}

pub(super) fn emit_error_outcome_event(error: &IdentityStageReconcileError, duration_millis: u64) {
    match error {
        IdentityStageReconcileError::StoreListFailed(store_error) => {
            warn!(
                error_kind = error.kind().name(),
                store_disposition = store_error.disposition().name(),
                store_refusal_kind = store_error
                    .refusal_kind()
                    .map_or("none", |kind| kind.name()),
                refusal_detail = %error,
                duration_millis,
                "identity-stage reconciliation pass failed"
            );
        }
        IdentityStageReconcileError::UnselectedIdentityStageMember { .. }
        | IdentityStageReconcileError::MemberDeclarationIdentifierMismatch { .. }
        | IdentityStageReconcileError::StageCompositionRefused(_)
        | IdentityStageReconcileError::OperationNotIrreversible { .. }
        | IdentityStageReconcileError::InvalidScanBatchLimit { .. }
        | IdentityStageReconcileError::InvalidRecordFilter(_)
        | IdentityStageReconcileError::ResumeCursorScopeInvalid { .. }
        | IdentityStageReconcileError::ExecutionTimestampZero
        | IdentityStageReconcileError::UnexpectedStoreOutputVariant { .. }
        | IdentityStageReconcileError::StoreOutputTableMismatch { .. }
        | IdentityStageReconcileError::StoreBatchLimitExceeded { .. }
        | IdentityStageReconcileError::NonAscendingLapsedRecordOrder { .. } => {
            warn!(
                error_kind = error.kind().name(),
                refusal_detail = %error,
                duration_millis,
                "identity-stage reconciliation pass failed"
            );
        }
    }
}

pub(super) fn emit_success_outcome_event(
    report: &IdentityStageReconcileReport,
    duration_millis: u64,
) {
    info!(
        duration_millis,
        observed_at_unix_millis = report.observed_at_unix_millis,
        finality_mode = report.finality_mode.name(),
        has_next_cursor = report.next_cursor.is_some(),
        scanned_count = u64::try_from(report.scanned_count).unwrap_or(u64::MAX),
        settled_output_count = u64::try_from(report.settled_output_count).unwrap_or(u64::MAX),
        settled_observed_failure_count =
            u64::try_from(report.settled_observed_failure_count).unwrap_or(u64::MAX),
        settled_already_claimed_count =
            u64::try_from(report.settled_already_claimed_count).unwrap_or(u64::MAX),
        deferred_live_lease_count =
            u64::try_from(report.deferred_live_lease_count).unwrap_or(u64::MAX),
        escalated_count = u64::try_from(report.escalated_count).unwrap_or(u64::MAX),
        "identity-stage reconciliation pass completed"
    );
}
