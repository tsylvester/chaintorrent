//! Read-only `InspectLock` and bounded-retry `InspectService` execution helpers for [`super::execution`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use lifecycle_port::acceptance::LifecycleAcceptedForms;
use lifecycle_port::declaration::{
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleFamilyInput,
    LifecycleFamilyOutput, LifecycleInspectionOperation, LifecycleLockOutcomeView,
    LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView,
};
use lifecycle_port::error::{LifecycleError, LifecyclePreCustodyDisposition};

use crate::error::WindowsServiceSupervisorFailureKind;
use crate::settings::WindowsServiceSettingsField;

use super::execution_helpers::{
    emit_deadline_setting_event, map_filesystem_err, map_scm_pre_custody_err,
    run_with_optional_timeout, sleep_backoff_if_runtime, supervisor_pre_custody_err,
};
use super::interface::{WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET, WindowsServiceLifecycleAdapter};
use super::lock_store::{classify_lock_marker, read_lock_marker};

pub(super) async fn handle_read_only_inspection(
    adapter: &WindowsServiceLifecycleAdapter,
    inspection_op: LifecycleInspectionOperation,
    stage_key: StageIdempotencyKey,
    accepted_forms: &LifecycleAcceptedForms,
    input: LifecycleFamilyInput,
) -> Result<LifecycleFamilyOutput, Box<LifecycleError>> {
    let operation = inspection_op.into_operation_kind();
    let cmd_view = match input
        .command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: accepted_forms.accepted_command_form,
        }) {
        Ok(view) => view,
        Err(_) => {
            return Err(supervisor_pre_custody_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                None,
                input.authorization,
            ));
        }
    };

    let outcome_view = match (inspection_op, &cmd_view) {
        (
            LifecycleInspectionOperation::InspectLock,
            LifecycleCommandView::SingleInstanceLock(lock_cmd),
        ) => {
            let effective_deadline = adapter.settings.supervisor_deadline_millis();
            let marker = match run_with_optional_timeout(
                effective_deadline,
                read_lock_marker(adapter, stage_key, lock_cmd, effective_deadline),
            )
            .await
            {
                Ok(Ok(m)) => m,
                Ok(Err(fs_err)) => {
                    return Err(map_filesystem_err(operation, fs_err, false, None));
                }
                Err(()) => {
                    emit_deadline_setting_event(operation, false);
                    return Err(supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::PreEffectFailure,
                        WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut,
                        None,
                        None,
                    ));
                }
            };
            let now = adapter.supervisor.current_unix_millis();
            let (lock_status, owner_principal, fencing_token, observed_at_unix_millis) =
                classify_lock_marker(marker.as_ref(), adapter.instance_id, lock_cmd, now);
            LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                host_platform: lock_cmd.host_platform,
                privilege_scope: lock_cmd.privilege_scope,
                lock_scope: lock_cmd.lock_scope,
                provisional: false,
                owner_principal,
                service_unit_id: lock_cmd.service_unit_id.clone(),
                lock_status,
                fencing_token,
                observed_at_unix_millis,
            })
        }
        (
            LifecycleInspectionOperation::InspectService,
            LifecycleCommandView::DaemonService(svc_cmd),
        ) => {
            let codec = accepted_forms
                .binary_root_codec
                .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
            let max_retries = adapter.settings.max_retry_attempts();
            let base_backoff = adapter.settings.retry_base_backoff_millis().unwrap_or(0);
            let max_backoff = adapter.settings.retry_max_backoff_millis().unwrap_or(0);
            let mut attempt: u8 = 0;
            let mut current_backoff = base_backoff;
            let svc_view = loop {
                match adapter.supervisor.inspect_service(svc_cmd, codec) {
                    Ok(view) => break view,
                    Err(scm_err) if scm_err.retryable && attempt < max_retries => {
                        attempt = attempt.saturating_add(1);
                        tracing::warn!(
                            target: WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET,
                            setting = WindowsServiceSettingsField::MaxRetryAttempts.name(),
                            attempt = attempt,
                            max_attempts = max_retries,
                            operation = operation.name(),
                            "lifecycle.windows_service.inspect_retry"
                        );
                        sleep_backoff_if_runtime(current_backoff).await;
                        current_backoff = current_backoff.saturating_mul(2).min(max_backoff);
                    }
                    Err(scm_err) => {
                        return Err(map_scm_pre_custody_err(operation, scm_err, None));
                    }
                }
            };
            LifecycleOutcomeView::ServiceOutcome(svc_view)
        }
        (LifecycleInspectionOperation::InspectLock, LifecycleCommandView::DaemonService(_))
        | (
            LifecycleInspectionOperation::InspectService,
            LifecycleCommandView::SingleInstanceLock(_),
        ) => {
            return Err(supervisor_pre_custody_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                None,
                None,
            ));
        }
    };

    let outcome = LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: accepted_forms.computed_outcome_form,
        view: outcome_view,
    })
    .map_err(|_| {
        supervisor_pre_custody_err(
            operation,
            LifecyclePreCustodyDisposition::PreEffectFailure,
            WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
            None,
            None,
        )
    })?;
    Ok(LifecycleFamilyOutput { outcome })
}
