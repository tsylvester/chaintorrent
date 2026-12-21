//! Direct workspace `tracing` span, structured outcome event, and setting-named event helpers for [`super::OperatorEscalationPortSubstitute`].

use crate::declaration::{
    EscalationRecordDisposition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIdentifier,
};
use crate::error::{OperatorEscalationError, OperatorEscalationRefusalKind};

pub(super) fn emit_lease_duration_event(lease_duration_millis: u64, current_unix_millis: u64) {
    tracing::info!(
        setting = "timing_policy.lease_duration_millis",
        lease_duration_millis = lease_duration_millis,
        current_unix_millis = current_unix_millis,
        "operator_escalation_substitute_lease_window_applied"
    );
}

pub(super) fn emit_oversized_alert_event(actual_bytes: usize, max_bytes: usize) {
    tracing::warn!(
        setting = "max_operator_escalation_alert_encoded_bytes",
        actual_bytes = actual_bytes,
        max_bytes = max_bytes,
        "operator_escalation_substitute_alert_size_ceiling_exceeded"
    );
}

pub(super) fn emit_escalate_success_event(
    duration_millis: u64,
    alert_form: OperatorEscalationAlertFormDescriptor,
    member_id: OperatorEscalationIdentifier,
    record_disposition: EscalationRecordDisposition,
) {
    tracing::info!(
        duration_millis = duration_millis,
        stage_id = alert_form.name(),
        member_id = member_id.name(),
        record_disposition = record_disposition.name(),
        "operator_escalation_substitute_escalate_succeeded"
    );
}

pub(super) fn emit_escalate_error_event(
    duration_millis: u64,
    alert_form: OperatorEscalationAlertFormDescriptor,
    member_id: OperatorEscalationIdentifier,
    error: &OperatorEscalationError,
) {
    let refusal_detail = error.refusal_kind().map_or(
        error.cause_kind().name(),
        OperatorEscalationRefusalKind::name,
    );
    tracing::warn!(
        duration_millis = duration_millis,
        stage_id = alert_form.name(),
        member_id = member_id.name(),
        disposition = error.disposition().name(),
        refusal_detail = refusal_detail,
        "operator_escalation_substitute_escalate_failed"
    );
}

pub(super) fn emit_reconcile_success_event(
    duration_millis: u64,
    alert_form: OperatorEscalationAlertFormDescriptor,
    member_id: OperatorEscalationIdentifier,
    has_receipt: bool,
) {
    tracing::info!(
        duration_millis = duration_millis,
        stage_id = alert_form.name(),
        member_id = member_id.name(),
        has_receipt = has_receipt,
        "operator_escalation_substitute_reconcile_succeeded"
    );
}

pub(super) fn emit_reconcile_error_event(
    duration_millis: u64,
    alert_form: OperatorEscalationAlertFormDescriptor,
    member_id: OperatorEscalationIdentifier,
    error: &OperatorEscalationError,
) {
    let refusal_detail = error.refusal_kind().map_or(
        error.cause_kind().name(),
        OperatorEscalationRefusalKind::name,
    );
    tracing::warn!(
        duration_millis = duration_millis,
        stage_id = alert_form.name(),
        member_id = member_id.name(),
        disposition = error.disposition().name(),
        refusal_detail = refusal_detail,
        "operator_escalation_substitute_reconcile_failed"
    );
}
