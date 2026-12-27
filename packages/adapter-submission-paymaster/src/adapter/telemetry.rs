//! Direct `tracing` structured event emitters and typed error builders for [`super::invoke`].

use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use submission_port::declaration::SubmissionOperationKind;
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, PreEffectRecoveryAction, SubmissionDisposition,
    SubmissionError, SubmissionRecoveryAction, ValueRefusalRecoveryAction,
};

use crate::error::{
    PaymasterErrorOutcome, PaymasterFailureCategory, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind, PaymasterWireFaultKind, TypedPaymasterSubmissionErrorParams,
};
use crate::settings::PaymasterSettingKey;

pub(super) fn emit_error_event(
    disposition: SubmissionDisposition,
    recovery_action: SubmissionRecoveryAction,
    failure_category: PaymasterFailureCategory,
    fault_label: &'static str,
) {
    tracing::warn!(
        target: "adapter_submission_paymaster::adapter",
        outcome = "error",
        disposition = disposition.name(),
        recovery_action = recovery_action.name(),
        failure_category = failure_category.name(),
        fault = fault_label,
        "paymaster submission operation failed"
    );
}

pub(super) fn emit_bound_reached_event(setting_key: PaymasterSettingKey) {
    tracing::warn!(
        target: "adapter_submission_paymaster::adapter",
        setting_key = setting_key.name(),
        "paymaster configured bound reached"
    );
}

pub(super) fn emit_retry_backoff_event(retry_attempt: u8, delay_millis: u64) {
    tracing::info!(
        target: "adapter_submission_paymaster::adapter",
        max_retry_attempts_key = PaymasterSettingKey::MaxRetryAttempts.name(),
        initial_backoff_key = PaymasterSettingKey::InitialBackoffMillis.name(),
        max_backoff_key = PaymasterSettingKey::MaxBackoffMillis.name(),
        retry_attempt = retry_attempt,
        scheduled_backoff_millis = delay_millis,
        "paymaster scheduling transient retry backoff"
    );
}

pub(super) fn emit_deadline_elapsed_event() {
    tracing::warn!(
        target: "adapter_submission_paymaster::adapter",
        setting_key = PaymasterSettingKey::CallDeadlineMillis.name(),
        "paymaster call deadline elapsed"
    );
}

pub(super) fn emit_lapsed_lease_event() {
    tracing::warn!(
        target: "adapter_submission_paymaster::adapter",
        setting_key = PaymasterSettingKey::CallDeadlineMillis.name(),
        refusal_kind = "lease_lapsed",
        "paymaster idempotency custody lease lapsed"
    );
}

pub(super) fn emit_outcome_event(outcome: &'static str) {
    tracing::info!(
        target: "adapter_submission_paymaster::adapter",
        outcome = outcome,
        "paymaster submission operation completed"
    );
}

pub(super) fn make_pre_effect_err(
    operation: SubmissionOperationKind,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
    fault_label: &'static str,
) -> SubmissionError {
    let err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation,
        kind: PaymasterSubmissionErrorKind::WireTransport {
            fault: PaymasterWireFaultKind::MalformedWireFrame,
            http_status: None,
            response_bytes: None,
        },
        outcome: PaymasterErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent,
        },
    });
    emit_error_event(
        err.disposition(),
        err.recovery_action(),
        err.category(),
        fault_label,
    );
    err.into_submission_error()
}

pub(super) fn make_value_refusal_err(
    operation: SubmissionOperationKind,
    kind: PaymasterSubmissionErrorKind,
    recovery_action: ValueRefusalRecoveryAction,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
    fault_label: &'static str,
) -> SubmissionError {
    let err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation,
        kind,
        outcome: PaymasterErrorOutcome::ValueRefusal {
            recovery_action,
            unconsumed_signed_intent,
        },
    });
    emit_error_event(
        err.disposition(),
        err.recovery_action(),
        err.category(),
        fault_label,
    );
    err.into_submission_error()
}

pub(super) fn make_ambiguous_wire_err(
    operation: SubmissionOperationKind,
    fault: PaymasterWireFaultKind,
    http_status: Option<u16>,
    response_bytes: Option<usize>,
) -> SubmissionError {
    let err = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
        operation,
        kind: PaymasterSubmissionErrorKind::WireTransport {
            fault,
            http_status,
            response_bytes,
        },
        outcome: PaymasterErrorOutcome::AmbiguousInFlightFailure {
            recovery_action: AmbiguousInFlightRecoveryAction::ReconcileInFlightSubmission,
        },
    });
    emit_error_event(
        err.disposition(),
        err.recovery_action(),
        err.category(),
        fault.name(),
    );
    err.into_submission_error()
}
