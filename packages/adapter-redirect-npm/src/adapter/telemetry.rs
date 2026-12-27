//! Direct secret-free `tracing` spans and structured outcome / elapsed-deadline events with zero measured durations (`RO-04`, `RO-05@v2`, `XA-04`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, FencingToken,
};
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectOperationKind, RedirectScope, RedirectSnapshotLifecycleState,
};
use redirect_port::error::RedirectError;
use redirect_port::port::RedirectSettlementObservationKind;

use crate::declaration::NPM_REDIRECT_IDENTIFIER;
use crate::error::NpmRedirectError;
use crate::settings::NpmRedirectSettingsField;

use super::interface::NPM_REDIRECT_TRACING_TARGET;

/// Formats the first 8 bytes of a `correlation_id` as lowercase hex for closed, secret-free span attribution.
pub(super) fn format_correlation_id(correlation_id: &[u8; CORRELATION_ID_BYTE_LENGTH]) -> String {
    let mut out = String::with_capacity(16_usize);
    for byte in correlation_id.iter().take(8_usize) {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
    }
    out
}

/// Creates the `redirect_npm.invoke` `tracing` span carrying closed identifiers and zero secret or nonce bytes.
pub(super) fn invoke_span(
    operation: RedirectOperationKind,
    scope: RedirectScope,
    backup_policy: RedirectBackupPolicy,
    execution_scope: ExecutionIdempotencyScopeKind,
    correlation_id: &str,
    is_resume_by_key: bool,
) -> tracing::Span {
    tracing::info_span!(
        target: NPM_REDIRECT_TRACING_TARGET,
        "redirect_npm.invoke",
        member = NPM_REDIRECT_IDENTIFIER.name(),
        operation = operation.name(),
        scope = scope.name(),
        backup_policy = backup_policy.name(),
        execution_scope = execution_scope.name(),
        correlation_id = correlation_id,
        is_resume_by_key = is_resume_by_key,
    )
}

/// Creates the `redirect_npm.observe_settlement` `tracing` span carrying closed identifiers and zero secret or nonce bytes.
pub(super) fn observe_span(
    operation: RedirectOperationKind,
    scope: RedirectScope,
    backup_policy: RedirectBackupPolicy,
    execution_scope: ExecutionIdempotencyScopeKind,
    correlation_id: &str,
    fencing_token: FencingToken,
) -> tracing::Span {
    tracing::info_span!(
        target: NPM_REDIRECT_TRACING_TARGET,
        "redirect_npm.observe_settlement",
        member = NPM_REDIRECT_IDENTIFIER.name(),
        operation = operation.name(),
        scope = scope.name(),
        backup_policy = backup_policy.name(),
        execution_scope = execution_scope.name(),
        correlation_id = correlation_id,
        fencing_token = fencing_token.sequence(),
    )
}

/// Emits a structured `tracing::info!` success outcome event inside `span` for `invoke`.
pub(super) fn emit_invoke_ok(
    span: &tracing::Span,
    lifecycle_state: RedirectSnapshotLifecycleState,
) {
    span.in_scope(|| {
        tracing::info!(
            target: NPM_REDIRECT_TRACING_TARGET,
            outcome = "ok",
            lifecycle_state = lifecycle_state.name(),
            "redirect_npm.invoke.ok"
        );
    });
}

/// Emits a structured `tracing::info!` success outcome event inside `span` for `observe_settlement`.
pub(super) fn emit_observe_ok(
    span: &tracing::Span,
    observation_kind: RedirectSettlementObservationKind,
) {
    span.in_scope(|| {
        tracing::info!(
            target: NPM_REDIRECT_TRACING_TARGET,
            outcome = "ok",
            observation_kind = observation_kind.name(),
            "redirect_npm.observe_settlement.ok"
        );
    });
}

/// Emits a secret-free structured `tracing::warn!` error outcome event inside `span`.
pub(super) fn emit_error_outcome(span: &tracing::Span, err: &RedirectError) {
    let disposition = err.disposition().name();
    let cause_kind = err.cause_kind().name();
    let refusal_kind = err.refusal_detail().map_or("none", |d| d.kind().name());
    let (category, recovery_action) = match err.downcast_member_source::<NpmRedirectError>() {
        Some(npm_err) => (npm_err.category().name(), npm_err.recovery_action().name()),
        None => ("none", "none"),
    };
    span.in_scope(|| {
        tracing::warn!(
            target: NPM_REDIRECT_TRACING_TARGET,
            outcome = "err",
            disposition = disposition,
            cause_kind = cause_kind,
            refusal_kind = refusal_kind,
            category = category,
            recovery_action = recovery_action,
            "redirect_npm.error"
        );
    });
}

/// Emits a structured `tracing::warn!` `deadline_elapsed` event naming the governing [`NpmRedirectSettingsField`] with zero measured durations.
pub(super) fn emit_deadline_elapsed(
    span: &tracing::Span,
    deadline_field: NpmRedirectSettingsField,
    deadline_millis: u64,
) {
    span.in_scope(|| {
        tracing::warn!(
            target: NPM_REDIRECT_TRACING_TARGET,
            event = "deadline_elapsed",
            deadline_field = deadline_field.name(),
            deadline_millis = deadline_millis,
            "redirect_npm.deadline_elapsed"
        );
    });
}
