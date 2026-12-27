//! Deterministic cross-OS in-memory Keychain backend with `KMAC256` sealing and fault injection behind `#[cfg(any(test, feature = "test-support"))]`.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use credential_store_port::declaration::{
    CredentialStoreOperationPlan, CredentialStoreStagePlanParams, SingleSlotOperationPlan,
    SlotTransitionOperationPlan, WrappingKeySlotId, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use credential_store_port::port::{CredentialStoreObservedSlot, CredentialStoreSlotObservation};
use protocol_products::deployment_identity::PrincipalId;

use crate::error::{MacosKeychainOsFailureKind, MacosKeychainSlotPreconditionKind};

use super::interface::{
    BackendError, BackendMutationParams, IMacosKeychainBackend, MacosKeychainSimulatedFault,
};
use super::sealing::in_memory_sealing::{
    SealedInMemoryKey, make_seal_key, seal_bytes, unseal_bytes,
};

struct InMemorySlotRecord {
    wrapping_key_width: WrappingKeyWidthClass,
    lifecycle_state: WrappingKeySlotLifecycleState,
    recorded_fencing_token: Option<FencingToken>,
    owner_stage_key: Option<ExecutionStageIdempotencyKey>,
    sealed_material: Option<SealedInMemoryKey>,
}

struct InMemoryKeychainState {
    fault: MacosKeychainSimulatedFault,
    slots: BTreeMap<PrincipalId, BTreeMap<WrappingKeySlotId, InMemorySlotRecord>>,
}

pub(super) struct InMemoryMacosKeychainBackend {
    keystore_namespace: String,
    seal_key: Option<SecretWrapper>,
    state: Mutex<InMemoryKeychainState>,
}

impl InMemoryMacosKeychainBackend {
    pub(super) fn new(keystore_namespace: String, fault: MacosKeychainSimulatedFault) -> Self {
        let seal_key = make_seal_key(&keystore_namespace);
        Self {
            keystore_namespace,
            seal_key,
            state: Mutex::new(InMemoryKeychainState {
                fault,
                slots: BTreeMap::new(),
            }),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, InMemoryKeychainState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

fn check_pre_op_fault(
    fault: MacosKeychainSimulatedFault,
    target_slot_id: Option<WrappingKeySlotId>,
) -> Result<(), BackendError> {
    match fault {
        MacosKeychainSimulatedFault::None
        | MacosKeychainSimulatedFault::InterruptedAfterMutation => Ok(()),
        MacosKeychainSimulatedFault::KeychainLocked => Err(BackendError::PreEffectOs {
            kind: MacosKeychainOsFailureKind::KeychainLocked,
            os_status_code: Some(-25308),
            target_slot_id,
        }),
        MacosKeychainSimulatedFault::AccessDenied => Err(BackendError::PreEffectOs {
            kind: MacosKeychainOsFailureKind::AccessDenied,
            os_status_code: Some(-25293),
            target_slot_id,
        }),
        MacosKeychainSimulatedFault::CorruptItem => Err(BackendError::PreEffectOs {
            kind: MacosKeychainOsFailureKind::CorruptItem,
            os_status_code: Some(-25291),
            target_slot_id,
        }),
        MacosKeychainSimulatedFault::DeadlineExceeded => Err(BackendError::SimulatedDeadlineStall),
        MacosKeychainSimulatedFault::BackendUnavailable => Err(BackendError::PreEffectOs {
            kind: MacosKeychainOsFailureKind::BackendUnavailable,
            os_status_code: Some(-25304),
            target_slot_id,
        }),
        MacosKeychainSimulatedFault::SystemCallFailed => Err(BackendError::PreEffectOs {
            kind: MacosKeychainOsFailureKind::SystemCallFailed,
            os_status_code: Some(-50),
            target_slot_id,
        }),
    }
}

fn check_slot_fencing(
    target_slot_id: WrappingKeySlotId,
    presented_token: FencingToken,
    recorded_token: Option<FencingToken>,
) -> Result<(), BackendError> {
    if let Some(recorded) = recorded_token
        && presented_token < recorded
    {
        return Err(BackendError::SlotPrecondition {
            kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
            target_slot_id,
        });
    }
    Ok(())
}

fn check_slot_width(
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    actual_width: WrappingKeyWidthClass,
) -> Result<(), BackendError> {
    if actual_width != expected_width {
        return Err(BackendError::SlotPrecondition {
            kind: MacosKeychainSlotPreconditionKind::WrappingKeyWidthMismatch,
            target_slot_id,
        });
    }
    Ok(())
}

struct StageProvisionalInput<'a> {
    principal: &'a PrincipalId,
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    sealed_material: Option<SealedInMemoryKey>,
}

fn apply_provisional_write(
    state: &mut InMemoryKeychainState,
    input: StageProvisionalInput<'_>,
) -> Result<(), BackendError> {
    if let Some(existing) = state
        .slots
        .get(input.principal)
        .and_then(|map| map.get(&input.target_slot_id))
    {
        check_slot_fencing(
            input.target_slot_id,
            input.fencing_token,
            existing.recorded_fencing_token,
        )?;
        let idempotent_same_stage = existing.lifecycle_state
            == WrappingKeySlotLifecycleState::Provisional
            && existing.wrapping_key_width == input.expected_width
            && existing.recorded_fencing_token == Some(input.fencing_token)
            && existing.owner_stage_key == Some(input.stage_key);
        if idempotent_same_stage {
            return Ok(());
        }
        return Err(BackendError::SlotPrecondition {
            kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
            target_slot_id: input.target_slot_id,
        });
    }

    let _ = state
        .slots
        .entry(input.principal.clone())
        .or_default()
        .insert(
            input.target_slot_id,
            InMemorySlotRecord {
                wrapping_key_width: input.expected_width,
                lifecycle_state: WrappingKeySlotLifecycleState::Provisional,
                recorded_fencing_token: Some(input.fencing_token),
                owner_stage_key: Some(input.stage_key),
                sealed_material: input.sealed_material,
            },
        );
    Ok(())
}

impl IMacosKeychainBackend for InMemoryMacosKeychainBackend {
    fn load_wrapping_key(
        &self,
        holder_principal: &PrincipalId,
        target_slot_id: WrappingKeySlotId,
        expected_width: WrappingKeyWidthClass,
    ) -> Result<Vec<u8>, BackendError> {
        let guard = self.lock_state();
        check_pre_op_fault(guard.fault, Some(target_slot_id))?;

        let Some(record) = guard
            .slots
            .get(holder_principal)
            .and_then(|map| map.get(&target_slot_id))
        else {
            return Err(BackendError::PreEffectOs {
                kind: MacosKeychainOsFailureKind::SlotNotFound,
                os_status_code: Some(-25300),
                target_slot_id: Some(target_slot_id),
            });
        };
        if record.lifecycle_state != WrappingKeySlotLifecycleState::Active {
            return Err(BackendError::SlotPrecondition {
                kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                target_slot_id,
            });
        }
        check_slot_width(target_slot_id, expected_width, record.wrapping_key_width)?;
        let Some(ref seal_key) = self.seal_key else {
            return Err(BackendError::PreEffectOs {
                kind: MacosKeychainOsFailureKind::CorruptItem,
                os_status_code: None,
                target_slot_id: Some(target_slot_id),
            });
        };
        let Some(ref sealed) = record.sealed_material else {
            return Err(BackendError::PreEffectOs {
                kind: MacosKeychainOsFailureKind::CorruptItem,
                os_status_code: None,
                target_slot_id: Some(target_slot_id),
            });
        };
        unseal_bytes(
            seal_key,
            &self.keystore_namespace,
            holder_principal,
            target_slot_id,
            expected_width,
            sealed,
        )
        .ok_or(BackendError::PreEffectOs {
            kind: MacosKeychainOsFailureKind::CorruptItem,
            os_status_code: None,
            target_slot_id: Some(target_slot_id),
        })
    }

    fn apply_irreversible_mutation(
        &self,
        params: BackendMutationParams<'_>,
    ) -> Result<(), BackendError> {
        let principal = params.stage_plan_params.holder_principal();
        let primary_slot = params.stage_plan_params.primary_target_slot_id();
        let expected_width = params.stage_plan_params.expected_width();

        let mut guard = self.lock_state();
        check_pre_op_fault(guard.fault, Some(primary_slot))?;

        let sealed_material = match params.wrapping_key_bytes {
            Some(raw) => {
                let Some(ref seal_key) = self.seal_key else {
                    return Err(BackendError::PreEffectOs {
                        kind: MacosKeychainOsFailureKind::SystemCallFailed,
                        os_status_code: None,
                        target_slot_id: Some(primary_slot),
                    });
                };
                let Some(sealed) = seal_bytes(
                    seal_key,
                    &self.keystore_namespace,
                    principal,
                    primary_slot,
                    expected_width,
                    raw,
                ) else {
                    return Err(BackendError::PreEffectOs {
                        kind: MacosKeychainOsFailureKind::SystemCallFailed,
                        os_status_code: None,
                        target_slot_id: Some(primary_slot),
                    });
                };
                Some(sealed)
            }
            None => None,
        };

        match params.stage_plan_params.operation_plan() {
            CredentialStoreOperationPlan::SingleSlot(single) => match single {
                SingleSlotOperationPlan::StoreWrappingKey { target_slot_id, .. } => {
                    apply_provisional_write(
                        &mut guard,
                        StageProvisionalInput {
                            principal,
                            target_slot_id,
                            expected_width,
                            stage_key: params.stage_key,
                            fencing_token: params.fencing_token,
                            sealed_material,
                        },
                    )?;
                }
                SingleSlotOperationPlan::FinalizeWrappingKey { target_slot_id, .. } => {
                    let Some(record) = guard
                        .slots
                        .get_mut(principal)
                        .and_then(|map| map.get_mut(&target_slot_id))
                    else {
                        return Err(BackendError::SlotPrecondition {
                            kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                            target_slot_id,
                        });
                    };
                    check_slot_fencing(
                        target_slot_id,
                        params.fencing_token,
                        record.recorded_fencing_token,
                    )?;
                    check_slot_width(target_slot_id, expected_width, record.wrapping_key_width)?;
                    match record.lifecycle_state {
                        WrappingKeySlotLifecycleState::Provisional
                        | WrappingKeySlotLifecycleState::Active => {
                            record.lifecycle_state = WrappingKeySlotLifecycleState::Active;
                            record.recorded_fencing_token = Some(params.fencing_token);
                        }
                        WrappingKeySlotLifecycleState::CompensatedRemoved
                        | WrappingKeySlotLifecycleState::Retired => {
                            return Err(BackendError::SlotPrecondition {
                                kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                                target_slot_id,
                            });
                        }
                    }
                }
                SingleSlotOperationPlan::CompensateWrappingKey { target_slot_id, .. } => {
                    let existing = guard
                        .slots
                        .get_mut(principal)
                        .and_then(|map| map.get_mut(&target_slot_id));
                    match existing {
                        None => {
                            let _ = guard.slots.entry(principal.clone()).or_default().insert(
                                target_slot_id,
                                InMemorySlotRecord {
                                    wrapping_key_width: expected_width,
                                    lifecycle_state:
                                        WrappingKeySlotLifecycleState::CompensatedRemoved,
                                    recorded_fencing_token: Some(params.fencing_token),
                                    owner_stage_key: Some(params.stage_key),
                                    sealed_material: None,
                                },
                            );
                        }
                        Some(record) => {
                            check_slot_fencing(
                                target_slot_id,
                                params.fencing_token,
                                record.recorded_fencing_token,
                            )?;
                            check_slot_width(
                                target_slot_id,
                                expected_width,
                                record.wrapping_key_width,
                            )?;
                            match record.lifecycle_state {
                                WrappingKeySlotLifecycleState::Provisional
                                | WrappingKeySlotLifecycleState::CompensatedRemoved => {
                                    record.lifecycle_state =
                                        WrappingKeySlotLifecycleState::CompensatedRemoved;
                                    record.recorded_fencing_token = Some(params.fencing_token);
                                    drop(record.sealed_material.take());
                                }
                                WrappingKeySlotLifecycleState::Active
                                | WrappingKeySlotLifecycleState::Retired => {
                                    return Err(BackendError::SlotPrecondition {
                                        kind:
                                            MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                                        target_slot_id,
                                    });
                                }
                            }
                        }
                    }
                }
                SingleSlotOperationPlan::LoadWrappingKey { target_slot_id, .. } => {
                    return Err(BackendError::SlotPrecondition {
                        kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                        target_slot_id,
                    });
                }
            },
            CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                    let prior_slot_id = slot_pair.origin_slot_id();
                    let target_slot_id = slot_pair.target_slot_id();
                    {
                        let Some(prior) = guard
                            .slots
                            .get(principal)
                            .and_then(|map| map.get(&prior_slot_id))
                        else {
                            return Err(BackendError::SlotPrecondition {
                                kind: MacosKeychainSlotPreconditionKind::MissingPriorActiveSlot,
                                target_slot_id: prior_slot_id,
                            });
                        };
                        check_slot_fencing(
                            prior_slot_id,
                            params.fencing_token,
                            prior.recorded_fencing_token,
                        )?;
                        if prior.lifecycle_state != WrappingKeySlotLifecycleState::Active {
                            return Err(BackendError::SlotPrecondition {
                                kind: MacosKeychainSlotPreconditionKind::MissingPriorActiveSlot,
                                target_slot_id: prior_slot_id,
                            });
                        }
                    }
                    apply_provisional_write(
                        &mut guard,
                        StageProvisionalInput {
                            principal,
                            target_slot_id,
                            expected_width,
                            stage_key: params.stage_key,
                            fencing_token: params.fencing_token,
                            sealed_material,
                        },
                    )?;
                }
                SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                    let retired_slot_id = slot_pair.origin_slot_id();
                    let replacement_slot_id = slot_pair.target_slot_id();
                    {
                        let replacement = guard
                            .slots
                            .get(principal)
                            .and_then(|map| map.get(&replacement_slot_id));
                        match replacement {
                            Some(rep)
                                if rep.lifecycle_state == WrappingKeySlotLifecycleState::Active =>
                            {
                                check_slot_fencing(
                                    replacement_slot_id,
                                    params.fencing_token,
                                    rep.recorded_fencing_token,
                                )?;
                            }
                            Some(_) | None => {
                                return Err(BackendError::SlotPrecondition {
                                    kind:
                                        MacosKeychainSlotPreconditionKind::MissingActiveReplacementSlot,
                                    target_slot_id: replacement_slot_id,
                                });
                            }
                        }
                    }
                    let Some(retired) = guard
                        .slots
                        .get_mut(principal)
                        .and_then(|map| map.get_mut(&retired_slot_id))
                    else {
                        return Err(BackendError::SlotPrecondition {
                            kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                            target_slot_id: retired_slot_id,
                        });
                    };
                    check_slot_fencing(
                        retired_slot_id,
                        params.fencing_token,
                        retired.recorded_fencing_token,
                    )?;
                    check_slot_width(retired_slot_id, expected_width, retired.wrapping_key_width)?;
                    match retired.lifecycle_state {
                        WrappingKeySlotLifecycleState::Active
                        | WrappingKeySlotLifecycleState::Retired => {
                            retired.lifecycle_state = WrappingKeySlotLifecycleState::Retired;
                            retired.recorded_fencing_token = Some(params.fencing_token);
                            drop(retired.sealed_material.take());
                        }
                        WrappingKeySlotLifecycleState::Provisional
                        | WrappingKeySlotLifecycleState::CompensatedRemoved => {
                            return Err(BackendError::SlotPrecondition {
                                kind: MacosKeychainSlotPreconditionKind::UnexpectedSlotState,
                                target_slot_id: retired_slot_id,
                            });
                        }
                    }
                }
            },
        }

        if guard.fault == MacosKeychainSimulatedFault::InterruptedAfterMutation {
            return Err(BackendError::AmbiguousPostMutation {
                kind: MacosKeychainOsFailureKind::SystemCallFailed,
                os_status_code: Some(-25308),
                target_slot_id: Some(primary_slot),
            });
        }
        Ok(())
    }

    fn inspect_slot(
        &self,
        holder_principal: &PrincipalId,
        target_slot_id: WrappingKeySlotId,
    ) -> Result<CredentialStoreSlotObservation, BackendError> {
        let guard = self.lock_state();
        check_pre_op_fault(guard.fault, Some(target_slot_id))?;
        Ok(
            match guard
                .slots
                .get(holder_principal)
                .and_then(|map| map.get(&target_slot_id))
            {
                None => CredentialStoreSlotObservation::Absent,
                Some(record) => {
                    CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
                        wrapping_key_width: record.wrapping_key_width,
                        lifecycle_state: record.lifecycle_state,
                        recorded_fencing_token: record.recorded_fencing_token,
                    })
                }
            },
        )
    }

    fn is_primary_slot_already_applied(
        &self,
        stage_plan_params: &CredentialStoreStagePlanParams,
        active_fencing_token: FencingToken,
    ) -> bool {
        let guard = self.lock_state();
        let principal = stage_plan_params.holder_principal();
        let slot_id = stage_plan_params.primary_target_slot_id();
        let expected_width = stage_plan_params.expected_width();
        let expected_state = stage_plan_params.operation_kind().resulting_slot_state();
        match guard.slots.get(principal).and_then(|map| map.get(&slot_id)) {
            Some(record) => {
                record.wrapping_key_width == expected_width
                    && record.lifecycle_state == expected_state
                    && record
                        .recorded_fencing_token
                        .is_none_or(|recorded| recorded <= active_fencing_token)
            }
            None => false,
        }
    }

    fn set_simulated_fault(&self, fault: MacosKeychainSimulatedFault) {
        let mut guard = self.lock_state();
        guard.fault = fault;
    }
}
