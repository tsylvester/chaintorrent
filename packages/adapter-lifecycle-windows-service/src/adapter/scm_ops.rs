//! Locked Windows SCM conflict evaluation, read-only inspection, and state-transition helpers for [`super::scm_backend`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenComparison, ObservedSettlementFactKind,
};
use lifecycle_port::declaration::{
    LifecycleFinalityMode, LifecycleHostPlatform, LifecycleOperationKind, LifecyclePrivilegeScope,
    LifecycleServiceCommandView, LifecycleServiceOutcomeView, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleTargetKind,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::error::WindowsServiceSupervisorFailureKind;
use crate::settings::WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP;

use super::scm_backend::{
    LocalScmState, ScmConflictObservation, ScmServiceKey, ScmServiceMutationParams,
    ScmServiceRecord, ScmSupervisorError, WIN32_ERROR_SERVICE_DOES_NOT_EXIST,
    WIN32_ERROR_SERVICE_EXISTS, encode_observed_lifecycle_fact_bytes, extract_ct_merkle_root,
};

pub(super) fn service_key(cmd: &LifecycleServiceCommandView) -> ScmServiceKey {
    ScmServiceKey {
        lock_scope: cmd.lock_scope,
        principal_id_form: cmd.owner_principal.form_descriptor(),
        service_unit_id: cmd.service_unit_id.clone(),
    }
}

pub(super) fn is_wedged(state: &LocalScmState, key: &ScmServiceKey) -> bool {
    #[cfg(test)]
    {
        state.wedged_all || state.wedged_unit.as_ref().is_some_and(|w| w == key)
    }
    #[cfg(not(test))]
    {
        let _ = (state, key);
        false
    }
}

fn encode_ct_merkle_root(
    ct_root: CtMerkle512Root,
    codec_kind: MerkleCodecKind,
) -> Result<MerkleRootProduct, ScmSupervisorError> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic {
            root: ct_root.into_merkle_root(),
        },
    })
    .map_err(|_| ScmSupervisorError {
        failure_kind: WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
        win32_status_code: None,
        retryable: false,
        is_pre_custody_value_refusal: false,
        is_ambiguous_in_flight: false,
        is_shutdown_grace_timeout: false,
    })
}

pub(super) fn check_service_conflict_locked(
    guard: &LocalScmState,
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    cmd: &LifecycleServiceCommandView,
) -> Option<ScmConflictObservation> {
    let now = guard.current_unix_millis;
    let key = service_key(cmd);
    let entry = guard.services.get(&key);
    let wedged = is_wedged(guard, &key);
    let effective_runtime = if wedged {
        LifecycleServiceRuntimeState::Failed
    } else {
        entry.map_or(LifecycleServiceRuntimeState::Stopped, |e| e.runtime_state)
    };
    let effective_reg = entry.map_or(LifecycleServiceRegistrationState::NotInstalled, |e| {
        e.registration_state
    });
    let observed_token = entry.map_or(cmd.fencing_token, |e| e.observed_fencing_token);
    let observed_at = entry.map_or(now, |e| now.max(e.updated_at_unix_millis));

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
        let fact_bytes = encode_observed_lifecycle_fact_bytes(
            operation,
            LifecycleTargetKind::DaemonService,
            effective_reg.wire_code(),
            effective_runtime.wire_code(),
            observed_token,
        );
        return Some(ScmConflictObservation {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: observed_at,
            observed_fact_bytes: fact_bytes,
            failure_kind: WindowsServiceSupervisorFailureKind::ServiceTransitionFailed,
            win32_status_code: None,
        });
    }

    #[cfg(test)]
    let strict = guard.fault_mode == super::scm_backend::LocalScmFaultMode::StrictPrerequisite;
    #[cfg(not(test))]
    let strict = false;
    if !strict {
        return None;
    }

    if let Some(existing) = entry
        && cmd
            .fencing_token
            .compare_to_grant(existing.observed_fencing_token)
            == FencingTokenComparison::Superseded
    {
        let fact_bytes = encode_observed_lifecycle_fact_bytes(
            operation,
            LifecycleTargetKind::DaemonService,
            existing.registration_state.wire_code(),
            effective_runtime.wire_code(),
            existing.observed_fencing_token,
        );
        return Some(ScmConflictObservation {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: observed_at,
            observed_fact_bytes: fact_bytes,
            failure_kind: WindowsServiceSupervisorFailureKind::ServiceTransitionFailed,
            win32_status_code: None,
        });
    }

    match operation {
        LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::EnableService
            if effective_reg == LifecycleServiceRegistrationState::NotInstalled =>
        {
            let fact_bytes = encode_observed_lifecycle_fact_bytes(
                operation,
                LifecycleTargetKind::DaemonService,
                LifecycleServiceRegistrationState::NotInstalled.wire_code(),
                LifecycleServiceRuntimeState::Stopped.wire_code(),
                observed_token,
            );
            Some(ScmConflictObservation {
                fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: fact_bytes,
                failure_kind: WindowsServiceSupervisorFailureKind::ServiceNotInstalled,
                win32_status_code: Some(WIN32_ERROR_SERVICE_DOES_NOT_EXIST),
            })
        }
        LifecycleOperationKind::FinalizeService
            if effective_reg == LifecycleServiceRegistrationState::NotInstalled =>
        {
            let fact_bytes = encode_observed_lifecycle_fact_bytes(
                operation,
                LifecycleTargetKind::DaemonService,
                LifecycleServiceRegistrationState::NotInstalled.wire_code(),
                LifecycleServiceRuntimeState::Stopped.wire_code(),
                observed_token,
            );
            Some(ScmConflictObservation {
                fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: fact_bytes,
                failure_kind: WindowsServiceSupervisorFailureKind::ServiceNotInstalled,
                win32_status_code: Some(WIN32_ERROR_SERVICE_DOES_NOT_EXIST),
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
            let fact_bytes = encode_observed_lifecycle_fact_bytes(
                operation,
                LifecycleTargetKind::DaemonService,
                effective_reg.wire_code(),
                effective_runtime.wire_code(),
                observed_token,
            );
            Some(ScmConflictObservation {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: fact_bytes,
                failure_kind: WindowsServiceSupervisorFailureKind::ServiceAlreadyExists,
                win32_status_code: Some(WIN32_ERROR_SERVICE_EXISTS),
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

pub(super) fn inspect_service_locked(
    guard: &LocalScmState,
    cmd: &LifecycleServiceCommandView,
    binary_root_codec: MerkleCodecKind,
) -> Result<LifecycleServiceOutcomeView, ScmSupervisorError> {
    let now = guard.current_unix_millis;
    let key = service_key(cmd);
    let wedged = is_wedged(guard, &key);
    match guard.services.get(&key) {
        Some(entry) => {
            let runtime_state = if wedged {
                LifecycleServiceRuntimeState::Failed
            } else {
                entry.runtime_state
            };
            let active_binary_commitment = match entry.active_binary_root {
                Some(ct_root) => Some(encode_ct_merkle_root(ct_root, binary_root_codec)?),
                None => None,
            };
            Ok(LifecycleServiceOutcomeView {
                host_platform: LifecycleHostPlatform::Windows,
                privilege_scope: LifecyclePrivilegeScope::SystemElevated,
                lock_scope: cmd.lock_scope,
                provisional: false,
                owner_principal: entry.owner_principal.clone(),
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: entry.compatibility_suite_id.clone(),
                binary_root_codec,
                registration_state: entry.registration_state,
                runtime_state,
                restart_policy: entry.restart_policy,
                active_binary_commitment,
                fencing_token: entry.observed_fencing_token,
                observed_at_unix_millis: now.max(entry.updated_at_unix_millis),
            })
        }
        None => Ok(LifecycleServiceOutcomeView {
            host_platform: LifecycleHostPlatform::Windows,
            privilege_scope: LifecyclePrivilegeScope::SystemElevated,
            lock_scope: cmd.lock_scope,
            provisional: false,
            owner_principal: cmd.owner_principal.clone(),
            service_unit_id: cmd.service_unit_id.clone(),
            compatibility_suite_id: cmd.compatibility_suite_id.clone(),
            binary_root_codec,
            registration_state: LifecycleServiceRegistrationState::NotInstalled,
            runtime_state: if wedged {
                LifecycleServiceRuntimeState::Failed
            } else {
                LifecycleServiceRuntimeState::Stopped
            },
            restart_policy: cmd.restart_policy,
            active_binary_commitment: None,
            fencing_token: cmd.fencing_token,
            observed_at_unix_millis: now,
        }),
    }
}

pub(super) fn apply_service_mutation_locked(
    guard: &mut LocalScmState,
    scm_service_name: String,
    quoted_binary_command: String,
    params: ScmServiceMutationParams<'_>,
) -> Result<LifecycleServiceOutcomeView, ScmSupervisorError> {
    let now = guard.current_unix_millis;
    let cmd = params.cmd;
    let key = service_key(cmd);
    let ct_root = extract_ct_merkle_root(&cmd.binary_commitment, params.binary_root_codec)
        .map_err(|_| ScmSupervisorError {
            failure_kind: WindowsServiceSupervisorFailureKind::BinaryPathPolicyViolation,
            win32_status_code: None,
            retryable: false,
            is_pre_custody_value_refusal: true,
            is_ambiguous_in_flight: false,
            is_shutdown_grace_timeout: false,
        })?;
    let existing = guard.services.get(&key).cloned();
    let boot_reg = if cmd.enable_on_boot {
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

    let build_record = |reg: LifecycleServiceRegistrationState,
                        runtime: LifecycleServiceRuntimeState|
     -> ScmServiceRecord {
        ScmServiceRecord {
            scm_service_name: scm_service_name.clone(),
            quoted_binary_command: quoted_binary_command.clone(),
            non_interactive_session_zero: WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP,
            owner_principal: cmd.owner_principal.clone(),
            compatibility_suite_id: cmd.compatibility_suite_id.clone(),
            registration_state: reg,
            runtime_state: runtime,
            restart_policy: cmd.restart_policy,
            active_binary_root: Some(ct_root),
            observed_fencing_token: params.active_fencing_token,
            updated_at_unix_millis: now,
        }
    };

    let (registration_state, runtime_state, active_binary_commitment) = match params.operation {
        LifecycleOperationKind::InstallService => {
            let reg = match params.finality_mode {
                Some(LifecycleFinalityMode::Compensable) => {
                    LifecycleServiceRegistrationState::ProvisionalPendingFinalize
                }
                Some(LifecycleFinalityMode::Resumable) | None => boot_reg,
            };
            let runtime = LifecycleServiceRuntimeState::Stopped;
            let record = build_record(reg, runtime);
            debug_assert!(record.non_interactive_session_zero);
            debug_assert!(record.quoted_binary_command.starts_with('"'));
            debug_assert!(!record.scm_service_name.is_empty());
            guard.services.insert(key, record);
            (reg, runtime, Some(cmd.binary_commitment.clone()))
        }
        LifecycleOperationKind::FinalizeService => {
            guard
                .services
                .insert(key, build_record(boot_reg, existing_runtime));
            (
                boot_reg,
                existing_runtime,
                Some(cmd.binary_commitment.clone()),
            )
        }
        LifecycleOperationKind::CompensateService | LifecycleOperationKind::RemoveService => {
            guard.services.remove(&key);
            (
                LifecycleServiceRegistrationState::NotInstalled,
                LifecycleServiceRuntimeState::Stopped,
                None,
            )
        }
        LifecycleOperationKind::EnableService => {
            let reg = LifecycleServiceRegistrationState::InstalledEnabled;
            guard
                .services
                .insert(key, build_record(reg, existing_runtime));
            (reg, existing_runtime, Some(cmd.binary_commitment.clone()))
        }
        LifecycleOperationKind::StartService | LifecycleOperationKind::RestartService => {
            let runtime = LifecycleServiceRuntimeState::Running;
            guard
                .services
                .insert(key, build_record(existing_installed_reg, runtime));
            (
                existing_installed_reg,
                runtime,
                Some(cmd.binary_commitment.clone()),
            )
        }
        LifecycleOperationKind::StopService => {
            let runtime = LifecycleServiceRuntimeState::Stopped;
            guard
                .services
                .insert(key, build_record(existing_installed_reg, runtime));
            (
                existing_installed_reg,
                runtime,
                Some(cmd.binary_commitment.clone()),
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

    Ok(LifecycleServiceOutcomeView {
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: cmd.lock_scope,
        provisional: params.provisional,
        owner_principal: cmd.owner_principal.clone(),
        service_unit_id: cmd.service_unit_id.clone(),
        compatibility_suite_id: cmd.compatibility_suite_id.clone(),
        binary_root_codec: params.binary_root_codec,
        registration_state,
        runtime_state,
        restart_policy: cmd.restart_policy,
        active_binary_commitment,
        fencing_token: params.active_fencing_token,
        observed_at_unix_millis: now,
    })
}
