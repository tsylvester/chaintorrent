//! Synchronous simulated host lock and daemon service mutation helpers for [`super::LifecyclePortSubstitute`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleCodecKind};

use crate::declaration::{
    LifecycleCommandView, LifecycleFinalityMode, LifecycleLockOutcomeView, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeFormDescriptor, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView, LifecycleServiceCommandView,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
};
use crate::error::LifecycleReceiptSlot;

use super::interface_errors::LifecycleSubstituteMemberError;
use super::interface_identifiers_and_errors::{
    LifecycleSimulatedLockEntry, LifecycleSimulatedServiceEntry, LifecycleSubstituteInstanceId,
};
use super::interface_substitute::SubstituteHostState;
use super::invoke_host::{extract_ct_merkle_root, lock_unit_key, service_unit_key};

pub(super) struct HostMutationParams<'a> {
    pub(super) caller_instance_id: LifecycleSubstituteInstanceId,
    pub(super) operation: LifecycleOperationKind,
    pub(super) finality_mode: Option<LifecycleFinalityMode>,
    pub(super) active_fencing_token: FencingToken,
    pub(super) computed_outcome_form: LifecycleOutcomeFormDescriptor,
    pub(super) binary_root_codec: Option<MerkleCodecKind>,
    pub(super) cmd_view: &'a LifecycleCommandView,
}

fn build_service_entry(
    svc_cmd: &LifecycleServiceCommandView,
    registration_state: LifecycleServiceRegistrationState,
    runtime_state: LifecycleServiceRuntimeState,
    ct_root: CtMerkle512Root,
    active_fencing_token: FencingToken,
    updated_at_unix_millis: u64,
) -> LifecycleSimulatedServiceEntry {
    LifecycleSimulatedServiceEntry {
        owner_principal: svc_cmd.owner_principal.clone(),
        compatibility_suite: svc_cmd.compatibility_suite_id.clone(),
        registration_state,
        runtime_state,
        restart_policy: svc_cmd.restart_policy,
        active_binary_root: Some(ct_root),
        observed_fencing_token: active_fencing_token,
        updated_at_unix_millis,
    }
}

pub(super) fn apply_host_mutation_locked(
    state: &mut SubstituteHostState,
    params: HostMutationParams<'_>,
) -> Result<LifecycleOutcomeProduct, LifecycleSubstituteMemberError> {
    let now = state.current_unix_millis;
    let provisional = params.computed_outcome_form.is_provisional();
    let outcome_view = match params.cmd_view {
        LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
            let key = lock_unit_key(lock_cmd);
            let lock_status = match params.operation {
                LifecycleOperationKind::AcquireLock => {
                    let Some(lease_expires_at_unix_millis) =
                        now.checked_add(lock_cmd.lease_ttl_millis)
                    else {
                        return Err(LifecycleSubstituteMemberError::DeadlineArithmeticOverflow {
                            current_unix_millis: now,
                            duration_millis: lock_cmd.lease_ttl_millis,
                        });
                    };
                    state.locks.insert(
                        key,
                        LifecycleSimulatedLockEntry {
                            holder_instance_id: params.caller_instance_id,
                            owner_principal: lock_cmd.owner_principal.clone(),
                            fencing_token: params.active_fencing_token,
                            acquired_at_unix_millis: now,
                            lease_expires_at_unix_millis,
                            provisional,
                        },
                    );
                    LifecycleLockStatus::HeldByCaller
                }
                LifecycleOperationKind::ReleaseLock => {
                    state.locks.remove(&key);
                    LifecycleLockStatus::Unlocked
                }
                LifecycleOperationKind::InspectLock
                | LifecycleOperationKind::InstallService
                | LifecycleOperationKind::StartService
                | LifecycleOperationKind::StopService
                | LifecycleOperationKind::RestartService
                | LifecycleOperationKind::EnableService
                | LifecycleOperationKind::InspectService
                | LifecycleOperationKind::RemoveService
                | LifecycleOperationKind::FinalizeService
                | LifecycleOperationKind::CompensateService => LifecycleLockStatus::Unlocked,
            };
            LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                host_platform: lock_cmd.host_platform,
                privilege_scope: lock_cmd.privilege_scope,
                lock_scope: lock_cmd.lock_scope,
                provisional,
                owner_principal: lock_cmd.owner_principal.clone(),
                service_unit_id: lock_cmd.service_unit_id.clone(),
                lock_status,
                fencing_token: params.active_fencing_token,
                observed_at_unix_millis: now,
            })
        }
        LifecycleCommandView::DaemonService(svc_cmd) => {
            let key = service_unit_key(svc_cmd);
            let codec = params
                .binary_root_codec
                .unwrap_or(svc_cmd.binary_commitment.form().codec_kind());
            let ct_root =
                extract_ct_merkle_root(&svc_cmd.binary_commitment, codec).map_err(|source| {
                    LifecycleSubstituteMemberError::ProductReceipt {
                        slot: LifecycleReceiptSlot::Command,
                        source,
                    }
                })?;
            let existing = state.services.get(&key).cloned();
            let boot_reg = if svc_cmd.enable_on_boot {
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

            let (registration_state, runtime_state, active_binary_commitment) = match params
                .operation
            {
                LifecycleOperationKind::InstallService => {
                    let reg = match params.finality_mode {
                        Some(LifecycleFinalityMode::Compensable) => {
                            LifecycleServiceRegistrationState::ProvisionalPendingFinalize
                        }
                        Some(LifecycleFinalityMode::Resumable) | None => boot_reg,
                    };
                    let runtime = LifecycleServiceRuntimeState::Stopped;
                    state.services.insert(
                        key,
                        build_service_entry(
                            svc_cmd,
                            reg,
                            runtime,
                            ct_root,
                            params.active_fencing_token,
                            now,
                        ),
                    );
                    (reg, runtime, Some(svc_cmd.binary_commitment.clone()))
                }
                LifecycleOperationKind::FinalizeService => {
                    state.services.insert(
                        key,
                        build_service_entry(
                            svc_cmd,
                            boot_reg,
                            existing_runtime,
                            ct_root,
                            params.active_fencing_token,
                            now,
                        ),
                    );
                    (
                        boot_reg,
                        existing_runtime,
                        Some(svc_cmd.binary_commitment.clone()),
                    )
                }
                LifecycleOperationKind::CompensateService
                | LifecycleOperationKind::RemoveService => {
                    state.services.remove(&key);
                    (
                        LifecycleServiceRegistrationState::NotInstalled,
                        LifecycleServiceRuntimeState::Stopped,
                        None,
                    )
                }
                LifecycleOperationKind::EnableService => {
                    let reg = LifecycleServiceRegistrationState::InstalledEnabled;
                    state.services.insert(
                        key,
                        build_service_entry(
                            svc_cmd,
                            reg,
                            existing_runtime,
                            ct_root,
                            params.active_fencing_token,
                            now,
                        ),
                    );
                    (
                        reg,
                        existing_runtime,
                        Some(svc_cmd.binary_commitment.clone()),
                    )
                }
                LifecycleOperationKind::StartService | LifecycleOperationKind::RestartService => {
                    let runtime = LifecycleServiceRuntimeState::Running;
                    state.services.insert(
                        key,
                        build_service_entry(
                            svc_cmd,
                            existing_installed_reg,
                            runtime,
                            ct_root,
                            params.active_fencing_token,
                            now,
                        ),
                    );
                    (
                        existing_installed_reg,
                        runtime,
                        Some(svc_cmd.binary_commitment.clone()),
                    )
                }
                LifecycleOperationKind::StopService => {
                    let runtime = LifecycleServiceRuntimeState::Stopped;
                    state.services.insert(
                        key,
                        build_service_entry(
                            svc_cmd,
                            existing_installed_reg,
                            runtime,
                            ct_root,
                            params.active_fencing_token,
                            now,
                        ),
                    );
                    (
                        existing_installed_reg,
                        runtime,
                        Some(svc_cmd.binary_commitment.clone()),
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
            LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
                host_platform: svc_cmd.host_platform,
                privilege_scope: svc_cmd.privilege_scope,
                lock_scope: svc_cmd.lock_scope,
                provisional,
                owner_principal: svc_cmd.owner_principal.clone(),
                service_unit_id: svc_cmd.service_unit_id.clone(),
                compatibility_suite_id: svc_cmd.compatibility_suite_id.clone(),
                binary_root_codec: codec,
                registration_state,
                runtime_state,
                restart_policy: svc_cmd.restart_policy,
                active_binary_commitment,
                fencing_token: params.active_fencing_token,
                observed_at_unix_millis: now,
            })
        }
    };
    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: params.computed_outcome_form,
        view: outcome_view,
    })
    .map_err(|source| LifecycleSubstituteMemberError::ProductReceipt {
        slot: LifecycleReceiptSlot::Outcome,
        source,
    })
}
