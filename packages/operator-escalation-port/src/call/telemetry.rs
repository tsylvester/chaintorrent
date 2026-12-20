//! Secret-free hex identity formatting, elapsed-duration helper, and structured `tracing` outcome event helpers for [`super::call_operator_escalation`].

use std::time::Instant;

use crate::declaration::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationReceiptFormDescriptor,
};
use crate::error::OperatorEscalationError;

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn elapsed_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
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

pub(super) fn emit_call_failure_event(
    error: &OperatorEscalationError,
    alert_form: Option<OperatorEscalationAlertFormDescriptor>,
    started_at: Instant,
) {
    let duration_us = elapsed_micros(started_at);
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let degraded_dependency = error.degraded_dependency().name();
    let recovery_action = error.recovery_action().name();
    match (error.refusal_kind(), alert_form) {
        (Some(refusal_kind), Some(received_alert_form)) => {
            tracing::warn!(
                duration_us = duration_us,
                disposition = disposition,
                cause_kind = cause_kind,
                refusal_kind = refusal_kind.name(),
                degraded_dependency = degraded_dependency,
                recovery_action = recovery_action,
                alert_form = received_alert_form.name(),
                "operator escalation family call refused"
            );
        }
        (Some(refusal_kind), None) => {
            tracing::warn!(
                duration_us = duration_us,
                disposition = disposition,
                cause_kind = cause_kind,
                refusal_kind = refusal_kind.name(),
                degraded_dependency = degraded_dependency,
                recovery_action = recovery_action,
                "operator escalation family call refused"
            );
        }
        (None, Some(received_alert_form)) => {
            tracing::warn!(
                duration_us = duration_us,
                disposition = disposition,
                cause_kind = cause_kind,
                degraded_dependency = degraded_dependency,
                recovery_action = recovery_action,
                alert_form = received_alert_form.name(),
                "operator escalation family call failed"
            );
        }
        (None, None) => {
            tracing::warn!(
                duration_us = duration_us,
                disposition = disposition,
                cause_kind = cause_kind,
                degraded_dependency = degraded_dependency,
                recovery_action = recovery_action,
                "operator escalation family call failed"
            );
        }
    }
}

pub(super) fn emit_fresh_success_event(
    alert_form: OperatorEscalationAlertFormDescriptor,
    receipt_form: OperatorEscalationReceiptFormDescriptor,
    started_at: Instant,
) {
    let duration_us = elapsed_micros(started_at);
    tracing::info!(
        duration_us = duration_us,
        alert_form = alert_form.name(),
        receipt_form = receipt_form.name(),
        "operator escalation fresh call completed"
    );
}

pub(super) fn emit_resume_success_event(
    receipt_form: OperatorEscalationReceiptFormDescriptor,
    started_at: Instant,
) {
    let duration_us = elapsed_micros(started_at);
    tracing::info!(
        duration_us = duration_us,
        receipt_form = receipt_form.name(),
        "operator escalation resume_by_key call completed"
    );
}
