//! Private macOS `launchctl` supervisor interface, OS command runner with bounded exponential retry and deadline timeout, and Unix-epoch clock for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use lifecycle_port::declaration::{
    LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState,
};
use tracing::Instrument;

use crate::error::{
    LaunchdLocalFailureBoundaryParams, LaunchdLocalFailureDetail, LaunchdLocalFailureKind,
    LaunchdLocalFailureNewParams, LaunchdSupervisorPhase,
};
use crate::settings::{LaunchdRetryBackoffMode, LaunchdSettingField};

use super::instrumentation::emit_setting_warn;
use super::interface::LAUNCHD_ADAPTER_TRACING_TARGET;

pub(super) trait AdapterClock: Send + Sync {
    fn now_unix_millis(&self) -> u64;
}

pub(super) struct SystemUnixClock;

impl AdapterClock for SystemUnixClock {
    fn now_unix_millis(&self) -> u64 {
        let raw = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|dur| u64::try_from(dur.as_millis()).ok())
            .unwrap_or(MIN_ISSUED_AT_UNIX_MILLIS);
        raw.max(MIN_ISSUED_AT_UNIX_MILLIS)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LaunchctlAction {
    Print,
    Bootstrap,
    Bootout,
    Kickstart { kill_existing: bool },
    Kill,
    Enable,
}

impl LaunchctlAction {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Print => "print",
            Self::Bootstrap => "bootstrap",
            Self::Bootout => "bootout",
            Self::Kickstart {
                kill_existing: false,
            } => "kickstart",
            Self::Kickstart {
                kill_existing: true,
            } => "kickstart_kill",
            Self::Kill => "kill",
            Self::Enable => "enable",
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct LaunchctlRequest {
    pub(super) action: LaunchctlAction,
    pub(super) operation: LifecycleOperationKind,
    pub(super) privilege_scope: LifecyclePrivilegeScope,
    pub(super) label: String,
    pub(super) plist_path: String,
    pub(super) enable_on_boot: bool,
    pub(super) effective_deadline_millis: u64,
    pub(super) retry_backoff_mode: LaunchdRetryBackoffMode,
    pub(super) retry_max_attempts: u32,
    pub(super) retry_initial_backoff_millis: u64,
    pub(super) retry_max_backoff_millis: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LaunchctlSupervisorOutcome {
    pub(super) registration_state: LifecycleServiceRegistrationState,
    pub(super) runtime_state: LifecycleServiceRuntimeState,
}

pub(super) type LaunchctlFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<LaunchctlSupervisorOutcome, LaunchdLocalFailureDetail>>
            + Send
            + 'a,
    >,
>;

pub(super) trait LaunchctlSupervisor: Send + Sync {
    fn pre_custody_check(
        &self,
        _operation: LifecycleOperationKind,
        _privilege_scope: LifecyclePrivilegeScope,
    ) -> Result<(), LaunchdLocalFailureDetail> {
        Ok(())
    }

    fn is_strict_prerequisite_mode(&self) -> bool {
        false
    }

    fn is_crash_after_custody_before_effect(&self) -> bool {
        false
    }

    fn is_crash_after_effect_before_settle(&self) -> bool {
        false
    }

    fn is_verification_failed_after_settle(&self) -> bool {
        false
    }

    fn execute<'a>(&'a self, request: LaunchctlRequest) -> LaunchctlFuture<'a>;
}

pub(super) struct OsLaunchctlSupervisor;

impl LaunchctlSupervisor for OsLaunchctlSupervisor {
    fn execute<'a>(&'a self, request: LaunchctlRequest) -> LaunchctlFuture<'a> {
        let span = tracing::info_span!(
            target: LAUNCHD_ADAPTER_TRACING_TARGET,
            "launchctl_execute",
            member = "launchd",
            operation = request.operation.name(),
            action = request.action.name(),
            phase = LaunchdSupervisorPhase::DomainControl.name(),
        );
        Box::pin(run_os_launchctl_with_retry(request).instrument(span))
    }
}

async fn run_os_launchctl_with_retry(
    request: LaunchctlRequest,
) -> Result<LaunchctlSupervisorOutcome, LaunchdLocalFailureDetail> {
    let max_retries = match request.retry_backoff_mode {
        LaunchdRetryBackoffMode::Disabled => 0_u32,
        LaunchdRetryBackoffMode::BoundedExponential => request.retry_max_attempts,
    };
    let mut attempt: u32 = 0;
    let mut backoff_millis = request.retry_initial_backoff_millis;

    loop {
        match run_os_launchctl_once(&request).await {
            Ok(outcome) => return Ok(outcome),
            Err(detail) => {
                let is_retryable = matches!(
                    detail.kind(),
                    LaunchdLocalFailureKind::SupervisorInvocation
                        | LaunchdLocalFailureKind::SupervisorTimeout
                );
                if !is_retryable || attempt >= max_retries {
                    if is_retryable && max_retries > 0 {
                        emit_setting_warn(
                            LaunchdSettingField::RetryMaxAttempts,
                            request.operation,
                            LaunchdSupervisorPhase::DomainControl,
                            "retry_budget_exhausted",
                        );
                    }
                    return Err(detail);
                }
                attempt = attempt.saturating_add(1);
                emit_setting_warn(
                    LaunchdSettingField::RetryMaxAttempts,
                    request.operation,
                    LaunchdSupervisorPhase::DomainControl,
                    "bounded_retry_attempt",
                );
                let sleep_ms = backoff_millis.min(request.retry_max_backoff_millis);
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                backoff_millis = backoff_millis
                    .saturating_mul(2)
                    .min(request.retry_max_backoff_millis);
            }
        }
    }
}

async fn run_os_launchctl_once(
    request: &LaunchctlRequest,
) -> Result<LaunchctlSupervisorOutcome, LaunchdLocalFailureDetail> {
    let args = build_launchctl_args(request);
    let timeout_duration = Duration::from_millis(request.effective_deadline_millis);
    let action = request.action;
    let enable_on_boot = request.enable_on_boot;

    let join_fut =
        tokio::task::spawn_blocking(move || Command::new("/bin/launchctl").args(&args).output());

    let joined = match tokio::time::timeout(timeout_duration, join_fut).await {
        Ok(res) => res,
        Err(_) => {
            emit_setting_warn(
                LaunchdSettingField::SupervisorDeadlineMillis,
                request.operation,
                LaunchdSupervisorPhase::DomainControl,
                "supervisor_deadline_elapsed",
            );
            return Err(LaunchdLocalFailureDetail::new(
                LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorTimeout,
                    phase: LaunchdSupervisorPhase::DomainControl,
                    exit_code: None,
                },
            ));
        }
    };

    let output = match joined {
        Ok(Ok(out)) => out,
        Ok(Err(_)) | Err(_) => {
            return Err(LaunchdLocalFailureDetail::new(
                LaunchdLocalFailureNewParams {
                    kind: LaunchdLocalFailureKind::SupervisorInvocation,
                    phase: LaunchdSupervisorPhase::DomainControl,
                    exit_code: None,
                },
            ));
        }
    };

    let code = output.status.code();
    if output.status.success() {
        return Ok(outcome_for_successful_action(
            action,
            enable_on_boot,
            &output.stdout,
        ));
    }

    let kind = match code {
        Some(1 | 13) => LaunchdLocalFailureKind::PermissionDenied,
        Some(3 | 113) => LaunchdLocalFailureKind::UnitNotFound,
        _ => LaunchdLocalFailureKind::SupervisorInvocation,
    };
    let summary = format!("launchctl {} exited non-zero", action.name());
    let detail = LaunchdLocalFailureDetail::try_new(LaunchdLocalFailureBoundaryParams {
        kind,
        phase: LaunchdSupervisorPhase::DomainControl,
        exit_code: code,
        diagnostic_summary: Some(summary),
    })
    .unwrap_or_else(|_| {
        LaunchdLocalFailureDetail::new(LaunchdLocalFailureNewParams {
            kind,
            phase: LaunchdSupervisorPhase::DomainControl,
            exit_code: code,
        })
    });
    Err(detail)
}

fn build_launchctl_args(request: &LaunchctlRequest) -> Vec<String> {
    let domain = match request.privilege_scope {
        LifecyclePrivilegeScope::SystemElevated => "system".to_owned(),
        LifecyclePrivilegeScope::UserPersistent => "gui/501".to_owned(),
    };
    let service_target = format!("{domain}/{}", request.label);
    match request.action {
        LaunchctlAction::Print => vec!["print".to_owned(), service_target],
        LaunchctlAction::Bootstrap => {
            vec!["bootstrap".to_owned(), domain, request.plist_path.clone()]
        }
        LaunchctlAction::Bootout => vec!["bootout".to_owned(), service_target],
        LaunchctlAction::Kickstart { kill_existing } => {
            if kill_existing {
                vec!["kickstart".to_owned(), "-k".to_owned(), service_target]
            } else {
                vec!["kickstart".to_owned(), service_target]
            }
        }
        LaunchctlAction::Kill => vec!["kill".to_owned(), "SIGTERM".to_owned(), service_target],
        LaunchctlAction::Enable => vec!["enable".to_owned(), service_target],
    }
}

fn outcome_for_successful_action(
    action: LaunchctlAction,
    enable_on_boot: bool,
    stdout: &[u8],
) -> LaunchctlSupervisorOutcome {
    let reg_enabled = if enable_on_boot {
        LifecycleServiceRegistrationState::InstalledEnabled
    } else {
        LifecycleServiceRegistrationState::InstalledDisabled
    };
    match action {
        LaunchctlAction::Print => {
            let text = String::from_utf8_lossy(stdout);
            let runtime_state = if text.contains("state = running") {
                LifecycleServiceRuntimeState::Running
            } else if text.contains("state = spawn scheduled") {
                LifecycleServiceRuntimeState::Starting
            } else {
                LifecycleServiceRuntimeState::Stopped
            };
            LaunchctlSupervisorOutcome {
                registration_state: reg_enabled,
                runtime_state,
            }
        }
        LaunchctlAction::Bootstrap => LaunchctlSupervisorOutcome {
            registration_state: reg_enabled,
            runtime_state: LifecycleServiceRuntimeState::Stopped,
        },
        LaunchctlAction::Bootout => LaunchctlSupervisorOutcome {
            registration_state: LifecycleServiceRegistrationState::NotInstalled,
            runtime_state: LifecycleServiceRuntimeState::Stopped,
        },
        LaunchctlAction::Kickstart { .. } => LaunchctlSupervisorOutcome {
            registration_state: reg_enabled,
            runtime_state: LifecycleServiceRuntimeState::Running,
        },
        LaunchctlAction::Kill => LaunchctlSupervisorOutcome {
            registration_state: reg_enabled,
            runtime_state: LifecycleServiceRuntimeState::Stopped,
        },
        LaunchctlAction::Enable => LaunchctlSupervisorOutcome {
            registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
            runtime_state: LifecycleServiceRuntimeState::Stopped,
        },
    }
}
