//! Direct secret-free `tracing` spans and structured outcome/bound/retry/lease events with zero durations (`RO-05`, `XA-04`).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
    SubmissionPaymentClassForm,
};

use crate::error::RelayerSubmissionError;
use crate::settings::RelayerSettingsField;

use super::interface::{
    RELAYER_ADAPTER_TRACING_TARGET, RELAYER_INNER_CALL_SPAN_NAME, RELAYER_INVOKE_SPAN_NAME,
};

/// Closed span metadata for [`RELAYER_INVOKE_SPAN_NAME`] containing strictly closed-set names (`RO-05`, `XA-04`).
pub(super) struct InvokeSpanFields {
    pub(super) operation: SubmissionOperationKind,
    pub(super) finality_mode: SubmissionFinalityMode,
    pub(super) chain_namespace: Caip2ChainNamespace,
    pub(super) payment_class: SubmissionPaymentClassForm,
    pub(super) stage_key_scope: IdempotencyScopeKind,
    pub(super) envelope_kind: &'static str,
}

pub(super) fn create_invoke_span(fields: &InvokeSpanFields) -> tracing::Span {
    tracing::info_span!(
        target: RELAYER_ADAPTER_TRACING_TARGET,
        RELAYER_INVOKE_SPAN_NAME,
        member = SubmissionIdentifier::Relayer.name(),
        funding_mode = SubmissionFundingMode::Sponsored.name(),
        operation = fields.operation.name(),
        finality_mode = fields.finality_mode.name(),
        chain_namespace = fields.chain_namespace.name(),
        payment_class = fields.payment_class.name(),
        stage_key_scope = fields.stage_key_scope.name(),
        envelope_kind = fields.envelope_kind,
    )
}

pub(super) fn create_inner_call_span(family: &'static str, op: &'static str) -> tracing::Span {
    tracing::debug_span!(
        target: RELAYER_ADAPTER_TRACING_TARGET,
        RELAYER_INNER_CALL_SPAN_NAME,
        inner_family = family,
        inner_operation = op,
    )
}

pub(super) fn emit_success_outcome(operation: SubmissionOperationKind, output_kind: &'static str) {
    tracing::info!(
        target: RELAYER_ADAPTER_TRACING_TARGET,
        member = SubmissionIdentifier::Relayer.name(),
        operation = operation.name(),
        outcome = "ok",
        output_kind = output_kind,
        "relayer submission operation succeeded"
    );
}

pub(super) fn emit_error_outcome(error: &RelayerSubmissionError) {
    let unconsumed_form = error
        .unconsumed_signed_intent_form()
        .map_or("none", |form| form.name());
    tracing::warn!(
        target: RELAYER_ADAPTER_TRACING_TARGET,
        member = SubmissionIdentifier::Relayer.name(),
        operation = error.operation().name(),
        outcome = "err",
        disposition = error.disposition().name(),
        recovery_action = error.recovery_action().name(),
        failure_category = error.category().name(),
        unconsumed_signed_intent_form = unconsumed_form,
        "relayer submission operation failed"
    );
}

pub(super) fn emit_bound_or_deadline_warning(
    operation: SubmissionOperationKind,
    governing_field: RelayerSettingsField,
    reason: &'static str,
) {
    tracing::warn!(
        target: RELAYER_ADAPTER_TRACING_TARGET,
        member = SubmissionIdentifier::Relayer.name(),
        operation = operation.name(),
        governing_field = governing_field.name(),
        reason = reason,
        "relayer submission bound, deadline, or lease event"
    );
}

pub(super) fn emit_retry_warning(
    operation: SubmissionOperationKind,
    attempt_index: u8,
    max_retry_attempts: u8,
    backoff_delay_millis: u64,
) {
    tracing::warn!(
        target: RELAYER_ADAPTER_TRACING_TARGET,
        member = SubmissionIdentifier::Relayer.name(),
        operation = operation.name(),
        attempt_index = attempt_index,
        max_retry_attempts = max_retry_attempts,
        backoff_delay_millis = backoff_delay_millis,
        max_retry_attempts_field = RelayerSettingsField::MaxRetryAttempts.name(),
        initial_backoff_field = RelayerSettingsField::InitialBackoffMillis.name(),
        max_backoff_field = RelayerSettingsField::MaxBackoffMillis.name(),
        "relayer submission query retry scheduled"
    );
}
