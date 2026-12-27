//! Private Windows Task Scheduler conflict evaluation, scoped XML task-definition rendering, and service state-machine mutations for [`super::supervisor`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, ObservedSettlementFactKind,
};
use lifecycle_port::declaration::{
    LifecycleDeclarationError, LifecycleFinalityMode, LifecycleOperationKind,
    LifecycleRestartPolicy, LifecycleServiceCommandView, LifecycleServiceOutcomeView,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState, LifecycleTargetKind,
};
use protocol_products::merkle_commitment::MerkleCodecKind;
use zeroize::Zeroize;

use crate::error::ScheduledTaskSupervisorFailureKind;

use super::interface::ScheduledTaskSupervisorDriver;
use super::supervisor::{
    ObservedHostConflict, RegisteredScheduledTask, ScheduledTaskUnitKey,
    encode_observed_lifecycle_fact_bytes, extract_ct_merkle_root,
};

#[cfg(any(test, feature = "test-support"))]
use lifecycle_port::port_substitute::LifecyclePortContractFaultMode;

/// Bundled service-mutation parameters keeping [`ScheduledTaskSupervisorDriver::apply_service_mutation`] within clippy's argument limit.
pub(super) struct ServiceMutationRequest<'a> {
    pub(super) folder_prefix: &'a str,
    pub(super) operation: LifecycleOperationKind,
    pub(super) finality_mode: Option<LifecycleFinalityMode>,
    pub(super) active_fencing_token: FencingToken,
    pub(super) provisional: bool,
    pub(super) binary_root_codec: MerkleCodecKind,
    pub(super) cmd: &'a LifecycleServiceCommandView,
}

/// Renders and immediately scrubs a scoped Windows Task Scheduler XML registration envelope for `UserPersistent` tasks.
fn render_and_scrub_task_xml(
    folder_prefix: &str,
    unit_name: &str,
    restart_policy: LifecycleRestartPolicy,
    enable_on_boot: bool,
) {
    let mut xml = format!(
        "<Task version=\"1.4\"><RegistrationInfo><URI>{folder_prefix}\\{unit_name}</URI></RegistrationInfo><Principals><Principal><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Settings><Enabled>{enable_on_boot}</Enabled><RestartPolicy>{}</RestartPolicy></Settings></Task>",
        restart_policy.name(),
    );
    xml.zeroize();
}

impl ScheduledTaskSupervisorDriver {
    pub(super) fn check_service_conflict(
        &self,
        operation: LifecycleOperationKind,
        finality_mode: Option<LifecycleFinalityMode>,
        cmd: &LifecycleServiceCommandView,
    ) -> Option<ObservedHostConflict> {
        let key = ScheduledTaskUnitKey::from_service_cmd(cmd);
        let (now, entry, wedged, strict) = match self {
            Self::Local(state) => {
                let guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    guard.current_unix_millis,
                    guard.tasks.get(&key).cloned(),
                    false,
                    false,
                )
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                let guard = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    guard.current_unix_millis,
                    guard.tasks.get(&key).cloned(),
                    guard.is_wedged(&key),
                    guard.fault_mode
                        == LifecyclePortContractFaultMode::StrictPrerequisiteBeforeEffect,
                )
            }
        };
        let effective_runtime = if wedged {
            LifecycleServiceRuntimeState::Failed
        } else {
            entry
                .as_ref()
                .map_or(LifecycleServiceRuntimeState::Stopped, |e| e.runtime_state)
        };
        let effective_reg = entry
            .as_ref()
            .map_or(LifecycleServiceRegistrationState::NotInstalled, |e| {
                e.registration_state
            });
        let observed_token = entry
            .as_ref()
            .map_or(cmd.fencing_token, |e| e.observed_fencing_token);
        let observed_at = entry
            .as_ref()
            .map_or(now, |e| now.max(e.updated_at_unix_millis));

        let transitional = matches!(
            effective_runtime,
            LifecycleServiceRuntimeState::Starting | LifecycleServiceRuntimeState::Stopping
        );
        let failed_conflict = effective_runtime == LifecycleServiceRuntimeState::Failed
            && matches!(
                operation,
                LifecycleOperationKind::InstallService
                    | LifecycleOperationKind::StartService
                    | LifecycleOperationKind::StopService
                    | LifecycleOperationKind::EnableService
                    | LifecycleOperationKind::FinalizeService
            );
        if transitional || failed_conflict {
            return Some(ObservedHostConflict {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: encode_observed_lifecycle_fact_bytes(
                    operation,
                    LifecycleTargetKind::DaemonService,
                    effective_reg.wire_code(),
                    effective_runtime.wire_code(),
                    observed_token,
                ),
                failure_kind: ScheduledTaskSupervisorFailureKind::PostEffectStateDivergence,
            });
        }

        if !strict {
            return None;
        }

        if let Some(existing) = &entry
            && cmd
                .fencing_token
                .compare_to_grant(existing.observed_fencing_token)
                == FencingTokenComparison::Superseded
        {
            return Some(ObservedHostConflict {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: encode_observed_lifecycle_fact_bytes(
                    operation,
                    LifecycleTargetKind::DaemonService,
                    existing.registration_state.wire_code(),
                    effective_runtime.wire_code(),
                    existing.observed_fencing_token,
                ),
                failure_kind: ScheduledTaskSupervisorFailureKind::LockContention,
            });
        }

        match operation {
            LifecycleOperationKind::StartService
            | LifecycleOperationKind::StopService
            | LifecycleOperationKind::RestartService
            | LifecycleOperationKind::EnableService
                if effective_reg == LifecycleServiceRegistrationState::NotInstalled =>
            {
                Some(ObservedHostConflict {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    observed_at_unix_millis: observed_at,
                    observed_fact_bytes: encode_observed_lifecycle_fact_bytes(
                        operation,
                        LifecycleTargetKind::DaemonService,
                        LifecycleServiceRegistrationState::NotInstalled.wire_code(),
                        LifecycleServiceRuntimeState::Stopped.wire_code(),
                        observed_token,
                    ),
                    failure_kind: ScheduledTaskSupervisorFailureKind::TaskNotRegistered,
                })
            }
            LifecycleOperationKind::FinalizeService
                if effective_reg == LifecycleServiceRegistrationState::NotInstalled =>
            {
                Some(ObservedHostConflict {
                    fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                    observed_at_unix_millis: observed_at,
                    observed_fact_bytes: encode_observed_lifecycle_fact_bytes(
                        operation,
                        LifecycleTargetKind::DaemonService,
                        LifecycleServiceRegistrationState::NotInstalled.wire_code(),
                        LifecycleServiceRuntimeState::Stopped.wire_code(),
                        observed_token,
                    ),
                    failure_kind: ScheduledTaskSupervisorFailureKind::TaskNotRegistered,
                })
            }
            LifecycleOperationKind::InstallService
                if finality_mode == Some(LifecycleFinalityMode::Compensable)
                    && matches!(
                        effective_reg,
                        LifecycleServiceRegistrationState::InstalledDisabled
                            | LifecycleServiceRegistrationState::InstalledEnabled
                    ) =>
            {
                Some(ObservedHostConflict {
                    fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                    observed_at_unix_millis: observed_at,
                    observed_fact_bytes: encode_observed_lifecycle_fact_bytes(
                        operation,
                        LifecycleTargetKind::DaemonService,
                        effective_reg.wire_code(),
                        effective_runtime.wire_code(),
                        observed_token,
                    ),
                    failure_kind: ScheduledTaskSupervisorFailureKind::TaskDefinitionRejected,
                })
            }
            LifecycleOperationKind::AcquireLock
            | LifecycleOperationKind::ReleaseLock
            | LifecycleOperationKind::InspectLock
            | LifecycleOperationKind::InstallService
            | LifecycleOperationKind::StartService
            | LifecycleOperationKind::StopService
            | LifecycleOperationKind::RestartService
            | LifecycleOperationKind::EnableService
            | LifecycleOperationKind::InspectService
            | LifecycleOperationKind::RemoveService
            | LifecycleOperationKind::FinalizeService
            | LifecycleOperationKind::CompensateService => None,
        }
    }

    pub(super) fn apply_service_mutation(
        &self,
        req: ServiceMutationRequest<'_>,
    ) -> Result<LifecycleServiceOutcomeView, LifecycleDeclarationError> {
        let ct_root = extract_ct_merkle_root(&req.cmd.binary_commitment, req.binary_root_codec)?;
        render_and_scrub_task_xml(
            req.folder_prefix,
            req.cmd.service_unit_id.as_str(),
            req.cmd.restart_policy,
            req.cmd.enable_on_boot,
        );
        let key = ScheduledTaskUnitKey::from_service_cmd(req.cmd);
        let apply = |tasks: &mut BTreeMap<ScheduledTaskUnitKey, RegisteredScheduledTask>,
                     now: u64|
         -> LifecycleServiceOutcomeView {
            let existing = tasks.get(&key).cloned();
            let boot_reg = if req.cmd.enable_on_boot {
                LifecycleServiceRegistrationState::InstalledEnabled
            } else {
                LifecycleServiceRegistrationState::InstalledDisabled
            };
            let existing_runtime = existing
                .as_ref()
                .map_or(LifecycleServiceRuntimeState::Stopped, |e| e.runtime_state);
            let existing_installed_reg = existing
                .as_ref()
                .map(|e| e.registration_state)
                .filter(|&r| r != LifecycleServiceRegistrationState::NotInstalled)
                .unwrap_or(boot_reg);

            let make_entry = |reg, runtime| RegisteredScheduledTask {
                owner_principal: req.cmd.owner_principal.clone(),
                compatibility_suite: req.cmd.compatibility_suite_id.clone(),
                registration_state: reg,
                runtime_state: runtime,
                restart_policy: req.cmd.restart_policy,
                active_binary_root: Some(ct_root),
                observed_fencing_token: req.active_fencing_token,
                updated_at_unix_millis: now,
            };

            let (registration_state, runtime_state, active_binary_commitment) = match req.operation
            {
                LifecycleOperationKind::InstallService => {
                    let reg = match req.finality_mode {
                        Some(LifecycleFinalityMode::Compensable) => {
                            LifecycleServiceRegistrationState::ProvisionalPendingFinalize
                        }
                        Some(LifecycleFinalityMode::Resumable) | None => boot_reg,
                    };
                    let runtime = LifecycleServiceRuntimeState::Stopped;
                    tasks.insert(key, make_entry(reg, runtime));
                    (reg, runtime, Some(req.cmd.binary_commitment.clone()))
                }
                LifecycleOperationKind::FinalizeService => {
                    tasks.insert(key, make_entry(boot_reg, existing_runtime));
                    (
                        boot_reg,
                        existing_runtime,
                        Some(req.cmd.binary_commitment.clone()),
                    )
                }
                LifecycleOperationKind::CompensateService
                | LifecycleOperationKind::RemoveService => {
                    tasks.remove(&key);
                    (
                        LifecycleServiceRegistrationState::NotInstalled,
                        LifecycleServiceRuntimeState::Stopped,
                        None,
                    )
                }
                LifecycleOperationKind::EnableService => {
                    let reg = LifecycleServiceRegistrationState::InstalledEnabled;
                    tasks.insert(key, make_entry(reg, existing_runtime));
                    (
                        reg,
                        existing_runtime,
                        Some(req.cmd.binary_commitment.clone()),
                    )
                }
                LifecycleOperationKind::StartService | LifecycleOperationKind::RestartService => {
                    let runtime = LifecycleServiceRuntimeState::Running;
                    tasks.insert(key, make_entry(existing_installed_reg, runtime));
                    (
                        existing_installed_reg,
                        runtime,
                        Some(req.cmd.binary_commitment.clone()),
                    )
                }
                LifecycleOperationKind::StopService => {
                    let runtime = LifecycleServiceRuntimeState::Stopped;
                    tasks.insert(key, make_entry(existing_installed_reg, runtime));
                    (
                        existing_installed_reg,
                        runtime,
                        Some(req.cmd.binary_commitment.clone()),
                    )
                }
                LifecycleOperationKind::AcquireLock
                | LifecycleOperationKind::ReleaseLock
                | LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InspectService => (
                    LifecycleServiceRegistrationState::NotInstalled,
                    LifecycleServiceRuntimeState::Stopped,
                    None,
                ),
            };
            LifecycleServiceOutcomeView {
                host_platform: req.cmd.host_platform,
                privilege_scope: req.cmd.privilege_scope,
                lock_scope: req.cmd.lock_scope,
                provisional: req.provisional,
                owner_principal: req.cmd.owner_principal.clone(),
                service_unit_id: req.cmd.service_unit_id.clone(),
                compatibility_suite_id: req.cmd.compatibility_suite_id.clone(),
                binary_root_codec: req.binary_root_codec,
                registration_state,
                runtime_state,
                restart_policy: req.cmd.restart_policy,
                active_binary_commitment,
                fencing_token: req.active_fencing_token,
                observed_at_unix_millis: now,
            }
        };

        let view = match self {
            Self::Local(state) => {
                let mut guard = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = guard.current_unix_millis;
                apply(&mut guard.tasks, now)
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::Fixture { shared, .. } => {
                let mut guard = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = guard.current_unix_millis;
                apply(&mut guard.tasks, now)
            }
        };
        Ok(view)
    }
}
