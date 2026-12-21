//! Synchronous host lock/service inspection, pre-effect conflict evaluation, and `13`-byte observed-fact encoding helpers for [`super::LifecyclePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, ObservedSettlementFactKind,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleRootParams, MerkleCodecKind, MerkleRootForm, MerkleRootNarrowing,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::declaration::{
    LifecycleCommandView, LifecycleDeclarationError, LifecycleEncodingVersion,
    LifecycleFinalityMode, LifecycleLockCommandView, LifecycleLockOutcomeView, LifecycleLockScope,
    LifecycleLockStatus, LifecycleOperationKind, LifecycleServiceCommandView,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleTargetKind,
};
use crate::reconcile::OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH;

use super::interface_errors::LifecycleSubstituteMemberError;
use super::interface_identifiers_and_errors::{
    LifecycleHostUnitKey, LifecycleSubstituteInstanceId, LifecycleSubstituteState,
};
use super::interface_substitute::SubstituteHostState;

pub(super) struct LockInspectionResult {
    pub(super) outcome_view: LifecycleLockOutcomeView,
    pub(super) observed_expiry: Option<u64>,
}

pub(super) struct HostConflictObservation {
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
    pub(super) observed_fact_bytes: Vec<u8>,
    pub(super) member_error: LifecycleSubstituteMemberError,
}

pub(super) fn lock_unit_key(cmd: &LifecycleLockCommandView) -> LifecycleHostUnitKey {
    LifecycleHostUnitKey {
        host_platform: cmd.host_platform,
        privilege_scope: cmd.privilege_scope,
        lock_scope: cmd.lock_scope,
        principal_id_form: cmd.owner_principal.form_descriptor(),
        service_unit_id: cmd.service_unit_id.clone(),
    }
}

pub(super) fn service_unit_key(cmd: &LifecycleServiceCommandView) -> LifecycleHostUnitKey {
    LifecycleHostUnitKey {
        host_platform: cmd.host_platform,
        privilege_scope: cmd.privilege_scope,
        lock_scope: cmd.lock_scope,
        principal_id_form: cmd.owner_principal.form_descriptor(),
        service_unit_id: cmd.service_unit_id.clone(),
    }
}

fn is_wedged_daemon_unit(state: &SubstituteHostState, unit_key: &LifecycleHostUnitKey) -> bool {
    state.wedged_all_daemon_units
        || state
            .wedged_fault_unit
            .as_ref()
            .is_some_and(|wedged| wedged == unit_key)
}

fn encode_ct_merkle_root(
    ct_root: CtMerkle512Root,
    codec_kind: MerkleCodecKind,
) -> Result<MerkleRootProduct, LifecycleDeclarationError> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic {
            root: ct_root.into_merkle_root(),
        },
    })
    .map_err(LifecycleDeclarationError::MerkleCommitment)
}

pub(super) fn extract_ct_merkle_root(
    product: &MerkleRootProduct,
    codec_kind: MerkleCodecKind,
) -> Result<CtMerkle512Root, LifecycleDeclarationError> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::PlaintextPublic { codec_kind },
        })
        .map_err(LifecycleDeclarationError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => match root.into_narrowing() {
            MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Ok(ct_root),
            MerkleRootNarrowing::Blake3Bao1k(_) => {
                Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                    actual_form: product.form(),
                })
            }
        },
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => {
            Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                actual_form: product.form(),
            })
        }
    }
}

fn encode_observed_lifecycle_fact_bytes(
    operation: LifecycleOperationKind,
    target_kind: LifecycleTargetKind,
    status_or_reg_wire: u8,
    runtime_or_zero_wire: u8,
    fencing_token: FencingToken,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH);
    bytes.push(LifecycleEncodingVersion::V1.wire_code());
    bytes.push(operation.wire_code());
    bytes.push(target_kind.wire_code());
    bytes.push(status_or_reg_wire);
    bytes.push(runtime_or_zero_wire);
    bytes.extend_from_slice(&fencing_token.sequence().to_be_bytes());
    bytes
}

pub(super) fn inspect_lock_locked(
    state: &SubstituteHostState,
    caller_instance_id: LifecycleSubstituteInstanceId,
    cmd: &LifecycleLockCommandView,
) -> LockInspectionResult {
    let key = lock_unit_key(cmd);
    let now = state.current_unix_millis;
    if let Some(entry) = state.locks.get(&key) {
        if entry.lease_expires_at_unix_millis <= now {
            return LockInspectionResult {
                outcome_view: LifecycleLockOutcomeView {
                    host_platform: cmd.host_platform,
                    privilege_scope: cmd.privilege_scope,
                    lock_scope: cmd.lock_scope,
                    provisional: false,
                    owner_principal: cmd.owner_principal.clone(),
                    service_unit_id: cmd.service_unit_id.clone(),
                    lock_status: LifecycleLockStatus::Unlocked,
                    fencing_token: cmd.fencing_token,
                    observed_at_unix_millis: now,
                },
                observed_expiry: Some(entry.lease_expires_at_unix_millis),
            };
        }
        let applies = match cmd.lock_scope {
            LifecycleLockScope::MachineSingleInstance => true,
            LifecycleLockScope::UserPrincipalSingleInstance => {
                entry.owner_principal == cmd.owner_principal
            }
        };
        if applies {
            let lock_status = if entry.holder_instance_id == caller_instance_id {
                LifecycleLockStatus::HeldByCaller
            } else {
                LifecycleLockStatus::HeldByOtherInstance
            };
            return LockInspectionResult {
                outcome_view: LifecycleLockOutcomeView {
                    host_platform: cmd.host_platform,
                    privilege_scope: cmd.privilege_scope,
                    lock_scope: cmd.lock_scope,
                    provisional: false,
                    owner_principal: entry.owner_principal.clone(),
                    service_unit_id: cmd.service_unit_id.clone(),
                    lock_status,
                    fencing_token: entry.fencing_token,
                    observed_at_unix_millis: now.max(entry.acquired_at_unix_millis),
                },
                observed_expiry: None,
            };
        }
    }
    LockInspectionResult {
        outcome_view: LifecycleLockOutcomeView {
            host_platform: cmd.host_platform,
            privilege_scope: cmd.privilege_scope,
            lock_scope: cmd.lock_scope,
            provisional: false,
            owner_principal: cmd.owner_principal.clone(),
            service_unit_id: cmd.service_unit_id.clone(),
            lock_status: LifecycleLockStatus::Unlocked,
            fencing_token: cmd.fencing_token,
            observed_at_unix_millis: now,
        },
        observed_expiry: None,
    }
}

pub(super) fn inspect_service_locked(
    state: &SubstituteHostState,
    cmd: &LifecycleServiceCommandView,
    binary_root_codec: MerkleCodecKind,
) -> Result<LifecycleServiceOutcomeView, LifecycleDeclarationError> {
    let key = service_unit_key(cmd);
    let now = state.current_unix_millis;
    let wedged = is_wedged_daemon_unit(state, &key);
    match state.services.get(&key) {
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
                host_platform: cmd.host_platform,
                privilege_scope: cmd.privilege_scope,
                lock_scope: cmd.lock_scope,
                provisional: false,
                owner_principal: entry.owner_principal.clone(),
                service_unit_id: cmd.service_unit_id.clone(),
                compatibility_suite_id: entry.compatibility_suite.clone(),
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
            host_platform: cmd.host_platform,
            privilege_scope: cmd.privilege_scope,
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

pub(super) fn check_host_conflict_locked(
    state: &SubstituteHostState,
    caller_instance_id: LifecycleSubstituteInstanceId,
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    cmd_view: &LifecycleCommandView,
) -> Option<HostConflictObservation> {
    let now = state.current_unix_millis;
    match cmd_view {
        LifecycleCommandView::SingleInstanceLock(lock_cmd) => {
            if !matches!(
                operation,
                LifecycleOperationKind::AcquireLock | LifecycleOperationKind::ReleaseLock
            ) {
                return None;
            }
            let key = lock_unit_key(lock_cmd);
            let entry = state.locks.get(&key)?;
            if entry.lease_expires_at_unix_millis <= now
                || entry.holder_instance_id == caller_instance_id
            {
                return None;
            }
            let contends = match lock_cmd.lock_scope {
                LifecycleLockScope::MachineSingleInstance => true,
                LifecycleLockScope::UserPrincipalSingleInstance => {
                    entry.owner_principal == lock_cmd.owner_principal
                }
            };
            if !contends {
                return None;
            }
            let fact_bytes = encode_observed_lifecycle_fact_bytes(
                operation,
                LifecycleTargetKind::SingleInstanceLock,
                LifecycleLockStatus::HeldByOtherInstance.wire_code(),
                0_u8,
                entry.fencing_token,
            );
            Some(HostConflictObservation {
                fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                observed_at_unix_millis: now.max(entry.acquired_at_unix_millis),
                observed_fact_bytes: fact_bytes,
                member_error: LifecycleSubstituteMemberError::SingleInstanceLockContention {
                    unit_name: lock_cmd.service_unit_id.clone(),
                    lock_scope: lock_cmd.lock_scope,
                },
            })
        }
        LifecycleCommandView::DaemonService(svc_cmd) => {
            let key = service_unit_key(svc_cmd);
            let entry = state.services.get(&key);
            let wedged = is_wedged_daemon_unit(state, &key);
            let effective_runtime = if wedged {
                LifecycleServiceRuntimeState::Failed
            } else {
                entry.map_or(LifecycleServiceRuntimeState::Stopped, |e| e.runtime_state)
            };
            let effective_reg = entry
                .map_or(LifecycleServiceRegistrationState::NotInstalled, |e| {
                    e.registration_state
                });
            let observed_token = entry.map_or(svc_cmd.fencing_token, |e| e.observed_fencing_token);
            let observed_at = entry.map_or(now, |e| now.max(e.updated_at_unix_millis));

            let transitional_conflict = matches!(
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
            if transitional_conflict || failed_conflict {
                let fact_bytes = encode_observed_lifecycle_fact_bytes(
                    operation,
                    LifecycleTargetKind::DaemonService,
                    effective_reg.wire_code(),
                    effective_runtime.wire_code(),
                    observed_token,
                );
                return Some(HostConflictObservation {
                    fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                    observed_at_unix_millis: observed_at,
                    observed_fact_bytes: fact_bytes,
                    member_error:
                        LifecycleSubstituteMemberError::ServiceUnitUnresolvableRuntimeState {
                            operation,
                            unit_name: svc_cmd.service_unit_id.clone(),
                            runtime_state: effective_runtime,
                        },
                });
            }

            if state.active_state != LifecycleSubstituteState::StrictInstalledUnitPrerequisite {
                return None;
            }

            if let Some(existing) = entry
                && svc_cmd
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
                return Some(HostConflictObservation {
                    fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                    observed_at_unix_millis: observed_at,
                    observed_fact_bytes: fact_bytes,
                    member_error: LifecycleSubstituteMemberError::SupersededCommandFencingToken {
                        unit_name: svc_cmd.service_unit_id.clone(),
                        presented_token: svc_cmd.fencing_token,
                        observed_token: existing.observed_fencing_token,
                    },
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
                    Some(HostConflictObservation {
                        fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        observed_at_unix_millis: observed_at,
                        observed_fact_bytes: fact_bytes,
                        member_error: LifecycleSubstituteMemberError::ServiceUnitNotInstalled {
                            operation,
                            unit_name: svc_cmd.service_unit_id.clone(),
                        },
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
                    Some(HostConflictObservation {
                        fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
                        observed_at_unix_millis: observed_at,
                        observed_fact_bytes: fact_bytes,
                        member_error: LifecycleSubstituteMemberError::ServiceUnitNotInstalled {
                            operation,
                            unit_name: svc_cmd.service_unit_id.clone(),
                        },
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
                    Some(HostConflictObservation {
                        fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                        observed_at_unix_millis: observed_at,
                        observed_fact_bytes: fact_bytes,
                        member_error:
                            LifecycleSubstituteMemberError::ExistingCommittedServiceConflict {
                                unit_name: svc_cmd.service_unit_id.clone(),
                                registration_state: effective_reg,
                            },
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
    }
}
