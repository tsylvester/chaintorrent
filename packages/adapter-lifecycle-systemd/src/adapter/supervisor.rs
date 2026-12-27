//! Private Linux `systemd` supervisor backend trait, `systemctl` runner, and hardened unit-file renderer for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::process::Command;

use lifecycle_port::declaration::{
    LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState, LifecycleUnitName,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use zeroize::Zeroizing;

use crate::error::{
    SystemdSupervisorFailure, SystemdSupervisorFailureKind, SystemdSupervisorFailureParams,
    SystemdUnitDiagnosticState,
};
use crate::settings::{
    SYSTEMD_FORBID_SHELL_UNIT_EXECUTION, SYSTEMD_REQUIRE_NO_NEW_PRIVILEGES,
    SYSTEMD_REQUIRE_PRIVATE_TMP, SystemdLifecycleSettings,
};

/// Closed scope key identifying a Linux `systemd` lock or daemon unit across privilege, lock, and principal-width dimensions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct SystemdUnitScopeKey {
    pub(super) privilege_scope: LifecyclePrivilegeScope,
    pub(super) lock_scope: LifecycleLockScope,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) service_unit_id: LifecycleUnitName,
}

/// Request passed to [`SystemdSupervisorBackend::inspect_service`].
#[derive(Clone, Debug)]
pub(super) struct SupervisorInspectRequest {
    pub(super) unit_key: SystemdUnitScopeKey,
    pub(super) unit_name: String,
}

/// Request passed to [`SystemdSupervisorBackend::execute_service_action`].
#[derive(Clone, Debug)]
pub(super) struct SupervisorActionRequest {
    pub(super) operation: LifecycleOperationKind,
    pub(super) unit_key: SystemdUnitScopeKey,
    pub(super) unit_name: String,
    pub(super) enable_on_boot: bool,
    pub(super) provisional: bool,
}

/// Observed Linux `systemd` service registration and runtime state returned by [`SystemdSupervisorBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SupervisorServiceState {
    pub(super) registration_state: LifecycleServiceRegistrationState,
    pub(super) runtime_state: LifecycleServiceRuntimeState,
}

/// Sendable future returned by [`SystemdSupervisorBackend`] async methods.
pub(super) type SupervisorFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, SystemdSupervisorFailure>> + Send + 'a>>;

/// Private Linux `systemd` supervisor backend trait implemented by [`LinuxSystemdSupervisorBackend`] in production and by deterministic in-process fixtures in `#[cfg(test)]`.
pub(super) trait SystemdSupervisorBackend: Send + Sync {
    /// Returns the caller process instance identifier used for single-instance lock ownership comparison.
    fn holder_instance_id(&self) -> u64;

    /// Returns the effective observation timestamp (virtual clock in tests; caller-supplied key timestamp in production with zero `Instant::now()`).
    fn now_unix_millis(&self, fallback_unix_millis: u64) -> u64;

    /// Checks whether an outer-edge pre-custody supervisor refusal is active.
    fn pre_custody_check(
        &self,
        operation: LifecycleOperationKind,
        privilege_scope: LifecyclePrivilegeScope,
    ) -> Result<(), SystemdSupervisorFailure>;

    /// Returns whether a post-custody crash before host effect should be simulated (always `false` in production).
    fn post_custody_crash_before_effect(&self, operation: LifecycleOperationKind) -> bool;

    /// Returns whether a post-effect crash before durable settlement should be simulated (always `false` in production).
    fn post_effect_crash_before_settle(&self, operation: LifecycleOperationKind) -> bool;

    /// Returns whether a post-settlement verification failure should be simulated (always `false` in production).
    fn post_settle_verification_failed(&self, operation: LifecycleOperationKind) -> bool;

    /// Returns whether strict pre-effect installed-unit and fencing-token prerequisites are enforced.
    fn strict_unit_prerequisite(&self) -> bool;

    /// Returns whether `unit_key` is in a wedged `Failed` runtime state requiring operator escalation.
    fn is_wedged_unit(&self, unit_key: &SystemdUnitScopeKey) -> bool;

    /// Queries the supervisor for the current registration and runtime state of a `systemd` unit.
    fn inspect_service<'a>(
        &'a self,
        req: SupervisorInspectRequest,
    ) -> SupervisorFuture<'a, Option<SupervisorServiceState>>;

    /// Executes a `systemctl` service lifecycle action (`daemon-reload`, `enable`, `start`, `restart`, `stop`, `disable`).
    fn execute_service_action<'a>(
        &'a self,
        req: SupervisorActionRequest,
    ) -> SupervisorFuture<'a, SupervisorServiceState>;
}

/// Production Linux `systemd` supervisor backend invoking `systemctl --system` or `systemctl --user` via bounded `spawn_blocking`.
pub(super) struct LinuxSystemdSupervisorBackend;

impl SystemdSupervisorBackend for LinuxSystemdSupervisorBackend {
    fn holder_instance_id(&self) -> u64 {
        u64::from(std::process::id()).max(1_u64)
    }

    fn now_unix_millis(&self, fallback_unix_millis: u64) -> u64 {
        fallback_unix_millis
    }

    fn pre_custody_check(
        &self,
        _operation: LifecycleOperationKind,
        _privilege_scope: LifecyclePrivilegeScope,
    ) -> Result<(), SystemdSupervisorFailure> {
        Ok(())
    }

    fn post_custody_crash_before_effect(&self, _operation: LifecycleOperationKind) -> bool {
        false
    }

    fn post_effect_crash_before_settle(&self, _operation: LifecycleOperationKind) -> bool {
        false
    }

    fn post_settle_verification_failed(&self, _operation: LifecycleOperationKind) -> bool {
        false
    }

    fn strict_unit_prerequisite(&self) -> bool {
        false
    }

    fn is_wedged_unit(&self, _unit_key: &SystemdUnitScopeKey) -> bool {
        false
    }

    fn inspect_service<'a>(
        &'a self,
        req: SupervisorInspectRequest,
    ) -> SupervisorFuture<'a, Option<SupervisorServiceState>> {
        Box::pin(async move {
            let scope_flag = scope_flag_for(req.unit_key.privilege_scope);
            let unit_arg = format!("{}.service", req.unit_name);
            let result = tokio::task::spawn_blocking(move || {
                Command::new("systemctl")
                    .arg(scope_flag)
                    .arg("show")
                    .arg("--property=LoadState,ActiveState,UnitFileState")
                    .arg(&unit_arg)
                    .output()
            })
            .await;
            let output = match result {
                Ok(Ok(out)) => out,
                Ok(Err(_)) | Err(_) => {
                    return Err(SystemdSupervisorFailure::new(
                        SystemdSupervisorFailureParams {
                            kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
                            optional_unit_state: None,
                            optional_exit_code: None,
                        },
                    ));
                }
            };
            if !output.status.success() {
                return Err(SystemdSupervisorFailure::new(
                    SystemdSupervisorFailureParams {
                        kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
                        optional_unit_state: None,
                        optional_exit_code: output.status.code(),
                    },
                ));
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            Ok(parse_systemctl_show(&stdout))
        })
    }

    fn execute_service_action<'a>(
        &'a self,
        req: SupervisorActionRequest,
    ) -> SupervisorFuture<'a, SupervisorServiceState> {
        Box::pin(async move {
            let scope_flag = scope_flag_for(req.unit_key.privilege_scope);
            let unit_arg = format!("{}.service", req.unit_name);
            let verb = match req.operation {
                LifecycleOperationKind::InstallService
                | LifecycleOperationKind::FinalizeService
                | LifecycleOperationKind::CompensateService
                | LifecycleOperationKind::RemoveService => "daemon-reload",
                LifecycleOperationKind::EnableService => "enable",
                LifecycleOperationKind::StartService => "start",
                LifecycleOperationKind::RestartService => "restart",
                LifecycleOperationKind::StopService => "stop",
                LifecycleOperationKind::AcquireLock
                | LifecycleOperationKind::ReleaseLock
                | LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InspectService => "is-active",
            };
            let result = tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new("systemctl");
                cmd.arg(scope_flag).arg(verb);
                if verb != "daemon-reload" {
                    cmd.arg(&unit_arg);
                }
                cmd.output()
            })
            .await;
            let output = match result {
                Ok(Ok(out)) => out,
                Ok(Err(_)) | Err(_) => {
                    return Err(SystemdSupervisorFailure::new(
                        SystemdSupervisorFailureParams {
                            kind: SystemdSupervisorFailureKind::SupervisorUnavailable,
                            optional_unit_state: None,
                            optional_exit_code: None,
                        },
                    ));
                }
            };
            if !output.status.success() {
                let code = output.status.code();
                let kind = match code {
                    Some(4) => SystemdSupervisorFailureKind::UnitNotFound,
                    Some(5) => SystemdSupervisorFailureKind::PrivilegeDenied,
                    _ => SystemdSupervisorFailureKind::UnitStateTransitionRejected,
                };
                return Err(SystemdSupervisorFailure::new(
                    SystemdSupervisorFailureParams {
                        kind,
                        optional_unit_state: Some(SystemdUnitDiagnosticState::Failed),
                        optional_exit_code: code,
                    },
                ));
            }
            let reg = match req.operation {
                LifecycleOperationKind::InstallService if req.provisional => {
                    LifecycleServiceRegistrationState::ProvisionalPendingFinalize
                }
                LifecycleOperationKind::InstallService
                | LifecycleOperationKind::FinalizeService => {
                    if req.enable_on_boot {
                        LifecycleServiceRegistrationState::InstalledEnabled
                    } else {
                        LifecycleServiceRegistrationState::InstalledDisabled
                    }
                }
                LifecycleOperationKind::EnableService => {
                    LifecycleServiceRegistrationState::InstalledEnabled
                }
                LifecycleOperationKind::CompensateService
                | LifecycleOperationKind::RemoveService => {
                    LifecycleServiceRegistrationState::NotInstalled
                }
                LifecycleOperationKind::StartService
                | LifecycleOperationKind::RestartService
                | LifecycleOperationKind::StopService
                | LifecycleOperationKind::AcquireLock
                | LifecycleOperationKind::ReleaseLock
                | LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InspectService => {
                    if req.enable_on_boot {
                        LifecycleServiceRegistrationState::InstalledEnabled
                    } else {
                        LifecycleServiceRegistrationState::InstalledDisabled
                    }
                }
            };
            let runtime = match req.operation {
                LifecycleOperationKind::StartService | LifecycleOperationKind::RestartService => {
                    LifecycleServiceRuntimeState::Running
                }
                LifecycleOperationKind::InstallService
                | LifecycleOperationKind::StopService
                | LifecycleOperationKind::EnableService
                | LifecycleOperationKind::RemoveService
                | LifecycleOperationKind::FinalizeService
                | LifecycleOperationKind::CompensateService
                | LifecycleOperationKind::AcquireLock
                | LifecycleOperationKind::ReleaseLock
                | LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InspectService => LifecycleServiceRuntimeState::Stopped,
            };
            Ok(SupervisorServiceState {
                registration_state: reg,
                runtime_state: runtime,
            })
        })
    }
}

const fn scope_flag_for(privilege_scope: LifecyclePrivilegeScope) -> &'static str {
    match privilege_scope {
        LifecyclePrivilegeScope::SystemElevated => "--system",
        LifecyclePrivilegeScope::UserPersistent => "--user",
    }
}

fn parse_systemctl_show(stdout: &str) -> Option<SupervisorServiceState> {
    let mut load_state = "";
    let mut active_state = "";
    let mut unit_file_state = "";
    for line in stdout.lines() {
        if let Some(val) = line.strip_prefix("LoadState=") {
            load_state = val.trim();
        } else if let Some(val) = line.strip_prefix("ActiveState=") {
            active_state = val.trim();
        } else if let Some(val) = line.strip_prefix("UnitFileState=") {
            unit_file_state = val.trim();
        }
    }
    if load_state.is_empty() || load_state == "not-found" {
        return None;
    }
    let registration_state = if unit_file_state == "enabled" {
        LifecycleServiceRegistrationState::InstalledEnabled
    } else {
        LifecycleServiceRegistrationState::InstalledDisabled
    };
    let runtime_state = match active_state {
        "active" => LifecycleServiceRuntimeState::Running,
        "activating" => LifecycleServiceRuntimeState::Starting,
        "deactivating" => LifecycleServiceRuntimeState::Stopping,
        "failed" => LifecycleServiceRuntimeState::Failed,
        _ => LifecycleServiceRuntimeState::Stopped,
    };
    Some(SupervisorServiceState {
        registration_state,
        runtime_state,
    })
}

/// Renders a hardened Linux `systemd` unit file enforcing `PrivateTmp=yes`, `NoNewPrivileges=yes`, direct `ExecStart=`, `Restart=`, and bounded `TimeoutStopSec=`.
///
/// Returns `(rendered_bytes, clamped_shutdown_grace)` where `clamped_shutdown_grace` is `true` when `command_deadline_millis` exceeded `settings.systemctl_shutdown_grace_millis()`.
pub(super) fn render_systemd_unit_file(
    settings: &SystemdLifecycleSettings,
    unit_name: &LifecycleUnitName,
    restart_policy: LifecycleRestartPolicy,
    command_deadline_millis: u64,
) -> (Zeroizing<Vec<u8>>, bool) {
    let grace_millis = settings.systemctl_shutdown_grace_millis();
    let clamped = command_deadline_millis > grace_millis;
    let effective_stop_millis = command_deadline_millis.min(grace_millis);
    let restart_str = match restart_policy {
        LifecycleRestartPolicy::OnFailure => "on-failure",
        LifecycleRestartPolicy::Always => "always",
        LifecycleRestartPolicy::Never => "no",
    };
    let private_tmp = if SYSTEMD_REQUIRE_PRIVATE_TMP {
        "yes"
    } else {
        "no"
    };
    let no_new_privs = if SYSTEMD_REQUIRE_NO_NEW_PRIVILEGES {
        "yes"
    } else {
        "no"
    };
    let exec_line = if SYSTEMD_FORBID_SHELL_UNIT_EXECUTION {
        format!(
            "ExecStart=/usr/bin/chaintorrent-daemon --namespace {} --unit {}",
            settings.unit_namespace().as_str(),
            unit_name.as_str()
        )
    } else {
        format!(
            "ExecStart=/usr/bin/chaintorrent-daemon --unit {}",
            unit_name.as_str()
        )
    };
    let unit_text = format!(
        "[Unit]\nDescription=ChainTorrent daemon unit {ns}.{unit}\n\n[Service]\nType=simple\n{exec_line}\nPrivateTmp={private_tmp}\nNoNewPrivileges={no_new_privs}\nRestart={restart_str}\nTimeoutStopSec={effective_stop_millis}ms\n\n[Install]\nWantedBy=default.target\n",
        ns = settings.unit_namespace().as_str(),
        unit = unit_name.as_str(),
    );
    (Zeroizing::new(unit_text.into_bytes()), clamped)
}
