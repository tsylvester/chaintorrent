//! Direct workspace `tracing` span construction and secret-free outcome/timing-policy event helpers for [`super::reconcile_lifecycle`].

use std::fmt::{Display, Formatter};

use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::error::{IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind};
use idempotency_store_port::port::LapsedStageLeaseSummary;

use crate::error::{LIFECYCLE_CAPABILITY_NAME, LifecycleRefusalDetail};

use super::interface::{
    LifecycleReconcileError, LifecycleReconcileParams, LifecycleReconcilePayload,
    LifecycleReconcileReturn, LifecycleReconcileValidationError,
};

struct OptionalRefusalDetailDisplay<'a>(Option<&'a LifecycleRefusalDetail>);

impl Display for OptionalRefusalDetailDisplay<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(detail) => Display::fmt(detail, f),
            None => f.write_str("none"),
        }
    }
}

const fn validation_error_kind(err: &LifecycleReconcileValidationError) -> &'static str {
    match err {
        LifecycleReconcileValidationError::ZeroObservationTimestamp => "zero_observation_timestamp",
        LifecycleReconcileValidationError::ScanBatchZero => "scan_batch_zero",
        LifecycleReconcileValidationError::UnselectedMember { .. } => "unselected_member",
        LifecycleReconcileValidationError::ReadOnlyInspection { .. } => "read_only_inspection",
        LifecycleReconcileValidationError::ExecutionScopeMismatch { .. } => {
            "execution_scope_mismatch"
        }
        LifecycleReconcileValidationError::TargetCommand(_) => "target_command",
        LifecycleReconcileValidationError::CustodySlotMismatch { .. } => "custody_slot_mismatch",
        LifecycleReconcileValidationError::RecordedFingerprintMismatch { .. } => {
            "recorded_fingerprint_mismatch"
        }
        LifecycleReconcileValidationError::UnexpectedStoreOutput { .. } => {
            "unexpected_store_output"
        }
        LifecycleReconcileValidationError::SettledOutcomeDecode(_) => "settled_outcome_decode",
        LifecycleReconcileValidationError::OutcomeRecordAssembly(_) => "outcome_record_assembly",
        LifecycleReconcileValidationError::IdempotencyPrimitive(_) => "idempotency_primitive",
        LifecycleReconcileValidationError::UnexpectedInspectionTarget { .. } => {
            "unexpected_inspection_target"
        }
    }
}

pub(super) fn build_reconcile_span(
    params: &LifecycleReconcileParams,
    payload: &LifecycleReconcilePayload,
) -> tracing::Span {
    tracing::info_span!(
        "lifecycle_reconcile",
        run_key_scope = payload.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.run_key.issued_at_unix_millis(),
        stage_key_scope = payload.stage_key.execution_scope_kind().name(),
        stage_namespace = params.store_call_params.plan_params.namespace().as_str(),
        stage_operation = params.stage_plan_params.operation().name(),
        member_identifier = params.lifecycle_member.name(),
        store_member_identifier = params.store_call_params.identifier.name(),
    )
}

pub(super) fn emit_lapsed_lease_observed_event(
    params: &LifecycleReconcileParams,
    lapsed_summary: &LapsedStageLeaseSummary,
) {
    let lease_duration_millis = params
        .store_call_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    tracing::info!(
        lease_duration_millis = lease_duration_millis,
        lapsed_fencing_token = lapsed_summary.lapsed_fencing_token.sequence(),
        lease_expires_at_unix_millis = lapsed_summary.lease_expires_at_unix_millis,
        custodied_slot_count = lapsed_summary.custodied_slot_summaries.len(),
        "timing_policy.lease_duration_millis"
    );
}

pub(super) fn emit_reconcile_outcome_event(
    result: &LifecycleReconcileReturn,
    started_at_unix_millis: u64,
    latest_observed_at_unix_millis: u64,
) {
    let duration_millis = latest_observed_at_unix_millis.saturating_sub(started_at_unix_millis);
    match result {
        Ok(success) => {
            let resolution = success.resolution_kind().name();
            tracing::info!(
                capability = LIFECYCLE_CAPABILITY_NAME,
                outcome = "ok",
                resolution = resolution,
                duration_millis = duration_millis,
                "lifecycle reconciliation completed"
            );
        }
        Err(error) => match error {
            LifecycleReconcileError::Validation(val_err) => {
                tracing::warn!(
                    capability = LIFECYCLE_CAPABILITY_NAME,
                    outcome = "err",
                    error_category = "validation",
                    validation_kind = validation_error_kind(val_err),
                    duration_millis = duration_millis,
                    "lifecycle reconciliation failed validation"
                );
            }
            LifecycleReconcileError::Acceptance(acc_err) => {
                let refused_slot = acc_err
                    .refused_input_slot()
                    .map_or("none", crate::declaration::LifecycleInputSlot::name);
                tracing::warn!(
                    capability = LIFECYCLE_CAPABILITY_NAME,
                    outcome = "err",
                    error_category = "acceptance",
                    refused_slot = refused_slot,
                    duration_millis = duration_millis,
                    "lifecycle reconciliation refused by family acceptance"
                );
            }
            LifecycleReconcileError::IdempotencyStore(store_err) => {
                let summary = store_err.instrumentation_summary();
                let store_member = summary
                    .member_identifier
                    .map_or("none", IdempotencyStoreIdentifier::name);
                let refusal_kind = summary
                    .refusal_kind
                    .map_or("none", IdempotencyStoreRefusalKind::name);
                let rejected_slot = summary
                    .rejected_slot
                    .map_or("none", IdempotencyStoreSlotKind::name);
                tracing::warn!(
                    capability = LIFECYCLE_CAPABILITY_NAME,
                    outcome = "err",
                    error_category = "idempotency_store",
                    store_disposition = summary.disposition.name(),
                    store_operation = summary.operation_kind.name(),
                    store_member = store_member,
                    store_cause_kind = summary.cause_kind.name(),
                    store_refusal_kind = refusal_kind,
                    store_rejected_slot = rejected_slot,
                    unconsumed_slot_count = summary.unconsumed_slots.len(),
                    duration_millis = duration_millis,
                    "lifecycle reconciliation failed in idempotency store"
                );
            }
            LifecycleReconcileError::LifecyclePort(port_err) => {
                let refusal_kind = port_err
                    .refusal_detail()
                    .map_or("none", LifecycleRefusalDetail::refusal_name);
                let refusal_detail = OptionalRefusalDetailDisplay(port_err.refusal_detail());
                tracing::warn!(
                    capability = LIFECYCLE_CAPABILITY_NAME,
                    outcome = "err",
                    error_category = "lifecycle_port",
                    disposition = port_err.disposition().name(),
                    cause_kind = port_err.cause_kind().name(),
                    refusal_kind = refusal_kind,
                    refusal_detail = %refusal_detail,
                    recovery_action = port_err.recovery_action().name(),
                    duration_millis = duration_millis,
                    "lifecycle reconciliation failed in lifecycle port"
                );
            }
        },
    }
}
