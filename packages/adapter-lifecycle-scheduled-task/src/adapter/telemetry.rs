//! Direct secret-free `tracing` spans and structured outcome, retry, deadline, and lapsed-lease events on [`SCHEDULED_TASK_TRACING_TARGET`] (zero measured durations).

use filesystem_port::declaration::{FilesystemIdentifier, FilesystemOperationKind};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecycleOperationKind,
    LifecycleOutcomeFormDescriptor, LifecyclePrivilegeScope,
};
use lifecycle_port::error::{LifecycleError, LifecycleErrorCauseRef};
use tracing::{Span, info_span};

use crate::error::ScheduledTaskLifecycleError;
use crate::settings::ScheduledTaskSettingsField;

use super::interface::SCHEDULED_TASK_TRACING_TARGET;

/// Opens the outer `ILifecyclePort::invoke` span carrying closed identifiers alone (`RO-04`, `RO-05@v2`, `XA-04`).
pub(super) fn open_invoke_span(
    operation: LifecycleOperationKind,
    execution_scope: &'static str,
    envelope_kind: &'static str,
) -> Span {
    info_span!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        "scheduled_task_lifecycle_invoke",
        member = LifecycleIdentifier::ScheduledTask.name(),
        host_platform = LifecycleHostPlatform::Windows.name(),
        privilege_scope = LifecyclePrivilegeScope::UserPersistent.name(),
        lock_scope = LifecycleLockScope::UserPrincipalSingleInstance.name(),
        operation = operation.name(),
        execution_scope = execution_scope,
        envelope_kind = envelope_kind,
    )
}

/// Opens a child span around an inner `filesystem_port::call` invocation.
pub(super) fn open_filesystem_child_span(
    member: FilesystemIdentifier,
    operation: FilesystemOperationKind,
) -> Span {
    info_span!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        "scheduled_task_inner_filesystem_call",
        inner_port_family = "filesystem",
        inner_member = member.name(),
        inner_operation = operation.name(),
    )
}

/// Opens a child span around an inner `idempotency_store_port::call` invocation.
pub(super) fn open_idempotency_store_child_span(
    member: IdempotencyStoreIdentifier,
    operation: IdempotencyStoreOperationKind,
) -> Span {
    info_span!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        "scheduled_task_inner_idempotency_store_call",
        inner_port_family = "idempotency_store",
        inner_member = member.name(),
        inner_operation = operation.name(),
    )
}

/// Emits a structured `outcome = "ok"` event carrying closed `LifecycleOutcomeFormDescriptor` identifiers alone (zero measured durations).
pub(super) fn emit_outcome_ok(outcome_form: LifecycleOutcomeFormDescriptor) {
    tracing::info!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        outcome = "ok",
        target_kind = outcome_form.target_kind().name(),
        host_platform = outcome_form.host_platform().name(),
        privilege_scope = outcome_form.privilege_scope().name(),
        lock_scope = outcome_form.lock_scope().name(),
        provisional = outcome_form.is_provisional(),
        "scheduled task lifecycle invocation succeeded",
    );
}

/// Emits a structured `outcome = "err"` event carrying closed disposition, cause, refusal/source kind, and recovery-action identifiers alone (zero raw secrets or nonces).
pub(super) fn emit_outcome_err(error: &LifecycleError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let recovery_action = error.recovery_action().name();
    match error.cause() {
        LifecycleErrorCauseRef::RefusalDetail(detail) => {
            tracing::warn!(
                target: SCHEDULED_TASK_TRACING_TARGET,
                outcome = "err",
                disposition = disposition,
                cause_kind = cause_kind,
                refusal_detail = detail.kind().name(),
                recovery_action = recovery_action,
                "scheduled task lifecycle invocation refused",
            );
        }
        LifecycleErrorCauseRef::MemberSource(_) => {
            let source_kind = error
                .downcast_member_source::<ScheduledTaskLifecycleError>()
                .map_or("supervisor", |member| member.source_kind().name());
            tracing::warn!(
                target: SCHEDULED_TASK_TRACING_TARGET,
                outcome = "err",
                disposition = disposition,
                cause_kind = cause_kind,
                source_kind = source_kind,
                recovery_action = recovery_action,
                "scheduled task lifecycle invocation failed",
            );
        }
    }
}

/// Emits a structured retry event naming the governing retry-attempt and retry-backoff settings from [`crate::settings`].
pub(super) fn emit_transient_retry(
    operation: LifecycleOperationKind,
    attempt: u32,
    max_attempts: u32,
    backoff_millis: u64,
) {
    tracing::warn!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        event_kind = "supervisor_transient_retry",
        operation = operation.name(),
        attempt = attempt,
        max_attempts = max_attempts,
        backoff_millis = backoff_millis,
        governing_retry_setting = ScheduledTaskSettingsField::MaxRetryAttempts.name(),
        governing_initial_backoff_setting =
            ScheduledTaskSettingsField::InitialRetryBackoffMillis.name(),
        governing_max_backoff_setting = ScheduledTaskSettingsField::MaxRetryBackoffMillis.name(),
        "retrying transient Windows Task Scheduler supervisor fault",
    );
}

/// Emits a structured retry-ceiling exhaustion event naming `"max_retry_attempts"`.
pub(super) fn emit_retry_ceiling_reached(operation: LifecycleOperationKind, max_attempts: u32) {
    tracing::warn!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        event_kind = "supervisor_retry_ceiling_reached",
        operation = operation.name(),
        max_attempts = max_attempts,
        governing_setting = ScheduledTaskSettingsField::MaxRetryAttempts.name(),
        "Windows Task Scheduler retry ceiling reached",
    );
}

/// Emits a structured deadline-elapsed event naming `"supervisor_deadline_millis"` (zero measured durations).
pub(super) fn emit_deadline_elapsed(
    operation: LifecycleOperationKind,
    effective_deadline_millis: u64,
) {
    tracing::warn!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        event_kind = "supervisor_deadline_elapsed",
        operation = operation.name(),
        effective_deadline_millis = effective_deadline_millis,
        governing_setting = ScheduledTaskSettingsField::SupervisorDeadlineMillis.name(),
        "Windows Task Scheduler supervisor deadline elapsed",
    );
}

/// Emits a structured lapsed-lease event naming `"supervisor_deadline_millis"` when an idempotency-store lease has lapsed.
pub(super) fn emit_lease_lapsed(operation: LifecycleOperationKind) {
    tracing::warn!(
        target: SCHEDULED_TASK_TRACING_TARGET,
        event_kind = "idempotency_lease_lapsed",
        operation = operation.name(),
        governing_setting = ScheduledTaskSettingsField::SupervisorDeadlineMillis.name(),
        "durable idempotency store lease lapsed for scheduled task operation",
    );
}
