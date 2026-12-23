//! Direct `tracing` span-field formatting and structured outcome, deadline, and retry-wait event helpers for [`super`].

use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::declaration::{ClockOperationKind, RetryBackoffBounds};
use clock_port::error::{ClockDisposition, ClockError, ClockRefusalDetail};

use crate::error::{OsClockError, OsClockSyscallDiagnostic};
use crate::settings::OsClockSettingKey;

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let high = usize::from(byte.checked_div(16_u8).unwrap_or(0_u8));
        let low = usize::from(byte.checked_rem(16_u8).unwrap_or(0_u8));
        if let Some(&digit) = LOWERCASE_HEX_DIGITS.get(high) {
            out.push(char::from(digit));
        }
        if let Some(&digit) = LOWERCASE_HEX_DIGITS.get(low) {
            out.push(char::from(digit));
        }
    }
    out
}

pub(super) fn format_run_key(idempotency_key: &StageIdempotencyKey) -> String {
    format!(
        "{}:{}:{}",
        idempotency_key.scope_kind().name(),
        encode_lowercase_hex(idempotency_key.correlation_id()),
        idempotency_key.issued_at_unix_millis()
    )
}

fn elapsed_duration_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

pub(super) fn emit_ok_outcome_event(
    started_at: Instant,
    request_op: ClockOperationKind,
    output_op: ClockOperationKind,
) {
    let duration_micros = elapsed_duration_micros(started_at);
    tracing::info!(
        duration_micros,
        request_form_operation = request_op.name(),
        output_form_operation = output_op.name(),
        "adapter_clock_os.invoke completed"
    );
}

pub(super) fn emit_err_outcome_event(
    started_at: Instant,
    request_op: ClockOperationKind,
    output_op: ClockOperationKind,
    error: &ClockError,
) {
    let duration_micros = elapsed_duration_micros(started_at);
    let disposition = error.disposition().name();
    let (cause_kind, refusal_slot) = match error.refusal_detail() {
        Some(detail) => {
            let slot = match detail {
                ClockRefusalDetail::ReceiptFormRefusal { expected_slot } => expected_slot.name(),
                ClockRefusalDetail::UnselectedIdentifier { .. }
                | ClockRefusalDetail::ReplayedFailure { .. }
                | ClockRefusalDetail::LiveLeaseConflict
                | ClockRefusalDetail::KeyPayloadMismatch
                | ClockRefusalDetail::AlreadyClaimedSingleUseOutput => "none",
            };
            (detail.kind().name(), slot)
        }
        None => ("member_source", "none"),
    };
    let (failure_kind, syscall_diagnostic_kind, system_time_underflow_millis) =
        match error.downcast_member_source::<OsClockError>() {
            Some(os_err) => {
                let (diagnostic_kind, underflow_millis) = match os_err.syscall_diagnostic() {
                    Some(OsClockSyscallDiagnostic::SystemTimeUnderflow { underflow_millis }) => {
                        ("system_time_underflow", Some(underflow_millis))
                    }
                    None => ("none", None),
                };
                (os_err.kind().name(), diagnostic_kind, underflow_millis)
            }
            None => ("none", "none", None),
        };
    tracing::warn!(
        duration_micros,
        request_form_operation = request_op.name(),
        output_form_operation = output_op.name(),
        disposition,
        cause_kind,
        failure_kind,
        syscall_diagnostic_kind,
        system_time_underflow_millis,
        refusal_slot,
        "adapter_clock_os.invoke failed"
    );
}

pub(super) fn emit_deadline_exceeded_event(operation: ClockOperationKind, deadline_millis: u64) {
    tracing::warn!(
        setting = OsClockSettingKey::CallDeadlineMillis.name(),
        deadline_millis,
        operation = operation.name(),
        disposition = ClockDisposition::PreEffectFailure.name(),
        "adapter_clock_os operational call deadline exceeded"
    );
}

pub(super) fn emit_retry_wait_completed_event(
    bounds: RetryBackoffBounds,
    attempt_index: u32,
    waited_millis: u64,
) {
    let max_ceiling_millis = bounds.max_ceiling_millis();
    let at_ceiling = waited_millis == max_ceiling_millis;
    tracing::info!(
        setting = OsClockSettingKey::CallDeadlineMillis.name(),
        attempt_index = u64::from(attempt_index),
        waited_millis,
        max_ceiling_millis,
        at_ceiling,
        "adapter_clock_os retry backoff wait completed"
    );
}
