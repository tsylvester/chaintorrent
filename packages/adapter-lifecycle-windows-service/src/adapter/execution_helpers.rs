//! Error construction, single-use commitment, optional timeout/backoff, and secret-free `tracing` outcome/setting event helpers for [`super::execution`].

use std::future::Future;
use std::time::Duration;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use filesystem_port::error::FilesystemError;
use lifecycle_port::declaration::{
    LifecycleFamilyOutput, LifecycleInvocationEnvelope, LifecycleOperationKind,
    SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
};

use crate::error::{
    WindowsServiceErrorCause, WindowsServiceLifecycleError,
    WindowsServiceLifecycleErrorConstructorParams, WindowsServiceLifecycleErrorSpec,
    WindowsServiceLifecycleErrorVerifiedParams, WindowsServiceSupervisorFailureKind,
    map_filesystem_disposition,
};
use crate::settings::WindowsServiceSettingsField;

use super::interface::WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET;
use super::scm_backend::ScmSupervisorError;

pub(super) fn extract_envelope_auth(
    envelope: LifecycleInvocationEnvelope,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
        LifecycleInvocationEnvelope::ResumeByKey => None,
    }
}

pub(super) fn supervisor_pre_custody_err(
    operation: LifecycleOperationKind,
    disposition: LifecyclePreCustodyDisposition,
    failure_kind: WindowsServiceSupervisorFailureKind,
    win32_status_code: Option<u32>,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    Box::new(
        WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
            spec: WindowsServiceLifecycleErrorSpec::PreCustodySupervisor {
                operation,
                disposition,
                failure_kind,
                win32_status_code,
                unconsumed_authorization,
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) fn supervisor_post_custody_err(
    operation: LifecycleOperationKind,
    disposition: LifecyclePostCustodyDisposition,
    failure_kind: WindowsServiceSupervisorFailureKind,
    win32_status_code: Option<u32>,
) -> Box<LifecycleError> {
    Box::new(
        WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
            spec: WindowsServiceLifecycleErrorSpec::PostCustodySupervisor {
                operation,
                disposition,
                failure_kind,
                win32_status_code,
            },
        })
        .into_lifecycle_error(),
    )
}

pub(super) fn map_filesystem_err(
    operation: LifecycleOperationKind,
    source: Option<Box<FilesystemError>>,
    post_custody: bool,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    let Some(fs_err) = source else {
        return if post_custody {
            supervisor_post_custody_err(
                operation,
                LifecyclePostCustodyDisposition::AmbiguousInFlight,
                WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                None,
            )
        } else {
            supervisor_pre_custody_err(
                operation,
                LifecyclePreCustodyDisposition::PreEffectFailure,
                WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                None,
                unconsumed_authorization,
            )
        };
    };
    if post_custody {
        return Box::new(
            WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
                spec: WindowsServiceLifecycleErrorSpec::InnerFilesystem {
                    operation,
                    source: fs_err,
                },
            })
            .into_lifecycle_error(),
        );
    }
    let disposition = map_filesystem_disposition(fs_err.disposition());
    let auth_for_err = if disposition.admits_single_use_recovery() {
        unconsumed_authorization
    } else {
        None
    };
    match WindowsServiceLifecycleError::try_new(WindowsServiceLifecycleErrorConstructorParams {
        operation,
        disposition,
        cause: WindowsServiceErrorCause::Filesystem(fs_err),
        unconsumed_authorization: auth_for_err,
    }) {
        Ok(member_err) => Box::new(member_err.into_lifecycle_error()),
        Err(construction_err) => {
            let parts = construction_err.into_parts();
            let WindowsServiceErrorCause::Filesystem(inner) = parts.cause else {
                unreachable!("cause was constructed as Filesystem");
            };
            Box::new(
                WindowsServiceLifecycleError::new(WindowsServiceLifecycleErrorVerifiedParams {
                    spec: WindowsServiceLifecycleErrorSpec::InnerFilesystem {
                        operation,
                        source: inner,
                    },
                })
                .into_lifecycle_error(),
            )
        }
    }
}

pub(super) fn emit_deadline_setting_event(
    operation: LifecycleOperationKind,
    is_shutdown_grace: bool,
) {
    let setting = if is_shutdown_grace {
        WindowsServiceSettingsField::ShutdownGraceMillis.name()
    } else {
        WindowsServiceSettingsField::SupervisorDeadlineMillis.name()
    };
    tracing::warn!(
        target: WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET,
        setting = setting,
        operation = operation.name(),
        "lifecycle.windows_service.deadline_exceeded"
    );
}

pub(super) fn emit_outcome_event(result: &Result<LifecycleFamilyOutput, LifecycleError>) {
    match result {
        Ok(output) => {
            tracing::info!(
                target: WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET,
                outcome = "ok",
                provisional = output.outcome.form_descriptor().is_provisional(),
                "lifecycle.windows_service.outcome"
            );
        }
        Err(err) => {
            let refusal_kind = err
                .refusal_detail()
                .map_or("none", |detail| detail.kind().name());
            let supervisor_failure_kind = err
                .downcast_member_source::<WindowsServiceLifecycleError>()
                .and_then(WindowsServiceLifecycleError::supervisor_failure_kind)
                .map_or("none", |kind| kind.name());
            let auth_form_desc = match err.unconsumed_authorization_form() {
                Some(form) => format!(
                    "{}:{}:{}",
                    form.authorization_kind.name(),
                    form.privilege_scope.name(),
                    form.lock_scope.name(),
                ),
                None => "none".to_owned(),
            };
            tracing::warn!(
                target: WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET,
                outcome = "error",
                disposition = err.disposition().name(),
                cause_kind = err.cause_kind().name(),
                refusal_kind = refusal_kind,
                supervisor_failure_kind = supervisor_failure_kind,
                unconsumed_authorization_form = %auth_form_desc,
                "lifecycle.windows_service.outcome"
            );
        }
    }
}

pub(super) async fn run_with_optional_timeout<F, T>(deadline_millis: u64, fut: F) -> Result<T, ()>
where
    F: Future<Output = T>,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::timeout(Duration::from_millis(deadline_millis), fut)
            .await
            .map_err(|_| ())
    } else {
        Ok(fut.await)
    }
}

pub(super) async fn sleep_backoff_if_runtime(backoff_millis: u64) {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::sleep(Duration::from_millis(backoff_millis)).await;
    }
}

pub(super) fn commit_fresh_authorization(
    operation: LifecycleOperationKind,
    auth: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Result<(), Box<LifecycleError>> {
    if let Some(authorization) = auth
        && let Err(commit_err) = authorization.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
    {
        return Err(supervisor_pre_custody_err(
            operation,
            LifecyclePreCustodyDisposition::ValueRefusal,
            WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
            None,
            Some(commit_err.into_unconsumed()),
        ));
    }
    Ok(())
}

pub(super) fn map_scm_pre_custody_err(
    operation: LifecycleOperationKind,
    err: ScmSupervisorError,
    unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> Box<LifecycleError> {
    if err.failure_kind == WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut {
        emit_deadline_setting_event(operation, err.is_shutdown_grace_timeout);
    }
    let disposition = if err.is_pre_custody_value_refusal {
        LifecyclePreCustodyDisposition::ValueRefusal
    } else {
        LifecyclePreCustodyDisposition::PreEffectFailure
    };
    supervisor_pre_custody_err(
        operation,
        disposition,
        err.failure_kind,
        err.win32_status_code,
        unconsumed_authorization,
    )
}
