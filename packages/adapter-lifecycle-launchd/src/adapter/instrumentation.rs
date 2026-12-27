//! Direct secret-free `tracing` spans and structured outcome/setting events (zero measured durations) for [`super`].

use lifecycle_port::declaration::LifecycleOperationKind;
use lifecycle_port::error::{LifecycleCauseKind, LifecycleError};

use crate::error::{LaunchdLifecycleError, LaunchdSupervisorPhase};
use crate::settings::LaunchdSettingField;

use super::interface::LAUNCHD_ADAPTER_TRACING_TARGET;

pub(super) fn emit_ok_outcome(operation: LifecycleOperationKind, provisional: bool) {
    tracing::info!(
        target: LAUNCHD_ADAPTER_TRACING_TARGET,
        outcome = "ok",
        member = "launchd",
        operation = operation.name(),
        provisional = provisional,
        "launchd lifecycle operation completed"
    );
}

pub(super) fn emit_err_outcome(error: &LifecycleError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let recovery_action = error.recovery_action().name();
    let refusal_kind = error
        .refusal_detail()
        .map(|detail| detail.kind().name())
        .unwrap_or("none");
    let failure_kind = error
        .downcast_member_source::<LaunchdLifecycleError>()
        .map(|member_err| member_err.failure_kind().name())
        .unwrap_or("none");
    let auth_form = error
        .unconsumed_authorization_form()
        .map(|form| form.authorization_kind.name())
        .unwrap_or("none");

    match error.cause_kind() {
        LifecycleCauseKind::RefusalDetail => {
            tracing::warn!(
                target: LAUNCHD_ADAPTER_TRACING_TARGET,
                outcome = "err",
                capability = "lifecycle",
                member = "launchd",
                disposition = disposition,
                cause_kind = cause_kind,
                refusal_kind = refusal_kind,
                recovery_action = recovery_action,
                unconsumed_authorization = auth_form,
                "launchd lifecycle operation refused"
            );
        }
        LifecycleCauseKind::MemberSource => {
            tracing::warn!(
                target: LAUNCHD_ADAPTER_TRACING_TARGET,
                outcome = "err",
                capability = "lifecycle",
                member = "launchd",
                disposition = disposition,
                cause_kind = cause_kind,
                failure_kind = failure_kind,
                recovery_action = recovery_action,
                unconsumed_authorization = auth_form,
                "launchd lifecycle operation failed"
            );
        }
    }
}

pub(super) fn emit_setting_warn(
    setting: LaunchdSettingField,
    operation: LifecycleOperationKind,
    phase: LaunchdSupervisorPhase,
    reason: &'static str,
) {
    tracing::warn!(
        target: LAUNCHD_ADAPTER_TRACING_TARGET,
        setting = setting.name(),
        member = "launchd",
        operation = operation.name(),
        phase = phase.name(),
        reason = reason,
        "launchd operational setting bound applied"
    );
}
