//! Direct secret-free `tracing` outcome/retry/deadline emitters and bounded retry/deadline backend runner for [`super::port_impl`].

use std::time::Duration;

use tracing::Span;

use crate::error::{LinuxSecretServiceBackendFailureKind, LinuxSecretServiceError};

use super::backend::{BackendSlotOpError, is_retryable_backend_failure};
use super::interface::{
    ADAPTER_TRACING_TARGET, InternalInspectResult, InternalInvokeResult, LinuxSecretServiceAdapter,
};

pub(super) fn emit_invoke_outcome(span: &Span, result: &InternalInvokeResult) {
    span.in_scope(|| match result {
        Ok(output) => {
            let loaded_form = output.loaded_wrapping_key().map_or_else(
                || "none".to_owned(),
                |s| format!("{:?}", s.form_descriptor()),
            );
            tracing::info!(
                target: ADAPTER_TRACING_TARGET,
                outcome = "ok",
                resulting_slot_state = output.slot_receipt().resulting_slot_state().name(),
                loaded_wrapping_key_form = %loaded_form,
                "credential store invoke succeeded"
            );
        }
        Err(err) => {
            let error_kind = err
                .member_source_as::<LinuxSecretServiceError>()
                .map_or("none", |m| m.error_kind().name());
            let refusal_detail = err.refusal_detail().map_or("none", |d| d.kind_name());
            tracing::error!(
                target: ADAPTER_TRACING_TARGET,
                outcome = "err",
                disposition = err.disposition().name(),
                error_kind = error_kind,
                refusal_detail = refusal_detail,
                recovery_action = err.recovery_action().name(),
                "credential store invoke failed"
            );
        }
    });
}

pub(super) fn emit_inspect_outcome(span: &Span, result: &InternalInspectResult) {
    span.in_scope(|| match result {
        Ok(inspection) => {
            tracing::info!(
                target: ADAPTER_TRACING_TARGET,
                outcome = "ok",
                slot_presence = inspection.presence().name(),
                "credential store inspect_slot succeeded"
            );
        }
        Err(err) => {
            let error_kind = err
                .member_source_as::<LinuxSecretServiceError>()
                .map_or("none", |m| m.error_kind().name());
            let refusal_detail = err.refusal_detail().map_or("none", |d| d.kind_name());
            tracing::error!(
                target: ADAPTER_TRACING_TARGET,
                outcome = "err",
                disposition = err.disposition().name(),
                error_kind = error_kind,
                refusal_detail = refusal_detail,
                recovery_action = err.recovery_action().name(),
                "credential store inspect_slot failed"
            );
        }
    });
}

fn emit_retry_event(span: &Span, attempt: u8, failure_kind: LinuxSecretServiceBackendFailureKind) {
    span.in_scope(|| {
        tracing::warn!(
            target: ADAPTER_TRACING_TARGET,
            setting = "max_retry_attempts",
            backoff_setting = "retry_backoff_millis",
            attempt = attempt,
            backend_failure_kind = failure_kind.name(),
            "retrying transient linux secret service backend failure"
        );
    });
}

fn emit_deadline_event(span: &Span, call_deadline_millis: u64) {
    span.in_scope(|| {
        tracing::error!(
            target: ADAPTER_TRACING_TARGET,
            setting = "call_deadline_millis",
            call_deadline_millis = call_deadline_millis,
            "linux secret service backend call exceeded call_deadline_millis"
        );
    });
}

pub(super) async fn run_backend_with_retry_and_deadline<T, F>(
    adapter: &LinuxSecretServiceAdapter,
    span: &Span,
    mut op: F,
) -> Result<T, BackendSlotOpError>
where
    F: FnMut() -> Result<T, BackendSlotOpError>,
{
    let deadline = Duration::from_millis(adapter.settings.call_deadline_millis());
    let max_retries = adapter.settings.max_retry_attempts();
    let backoff = Duration::from_millis(adapter.settings.retry_backoff_millis());

    let bounded = tokio::time::timeout(deadline, async {
        let mut attempt: u8 = 0_u8;
        loop {
            #[cfg(test)]
            if let Some(fault) = adapter.backend.pop_test_fault() {
                match fault {
                    super::backend::InjectedBackendFault::Delay(delay) => {
                        tokio::time::sleep(delay).await;
                    }
                    super::backend::InjectedBackendFault::Failure(kind) => {
                        if is_retryable_backend_failure(kind) && attempt < max_retries {
                            attempt = attempt.saturating_add(1_u8);
                            emit_retry_event(span, attempt, kind);
                            tokio::time::sleep(backoff).await;
                            continue;
                        }
                        return Err(BackendSlotOpError::BackendFailure(kind));
                    }
                }
            }
            match op() {
                Ok(value) => return Ok(value),
                Err(BackendSlotOpError::BackendFailure(kind))
                    if is_retryable_backend_failure(kind) && attempt < max_retries =>
                {
                    attempt = attempt.saturating_add(1_u8);
                    emit_retry_event(span, attempt, kind);
                    tokio::time::sleep(backoff).await;
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await;

    match bounded {
        Ok(res) => res,
        Err(_elapsed) => {
            emit_deadline_event(span, adapter.settings.call_deadline_millis());
            Err(BackendSlotOpError::BackendFailure(
                LinuxSecretServiceBackendFailureKind::DeadlineExceeded,
            ))
        }
    }
}
