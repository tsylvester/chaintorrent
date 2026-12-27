//! Fenced slot-lifecycle state machine transitions for [`super::backend`].

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::VecDeque;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use credential_store_port::declaration::{
    CredentialStoreOperationPlan, CredentialStoreStagePlanParams, SingleSlotOperationPlan,
    SlotTransitionOperationPlan, WrappingKeySlotId, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::error::{LinuxSecretServiceBackendFailureKind, LinuxSecretServicePreEffectCause};

use super::backend::BackendSlotOpError;
#[cfg(test)]
use super::backend::InjectedBackendFault;
use super::backend_seal::SealedSlotMaterial;

pub(super) struct LinuxSecretServiceSlotRecord {
    pub(super) wrapping_key_width: WrappingKeyWidthClass,
    pub(super) lifecycle_state: WrappingKeySlotLifecycleState,
    pub(super) recorded_fencing_token: Option<FencingToken>,
    pub(super) owner_stage_key: Option<ExecutionStageIdempotencyKey>,
    pub(super) sealed_material: Option<SealedSlotMaterial>,
}

pub(super) struct LinuxSecretServiceBackendState {
    pub(super) slots:
        BTreeMap<PrincipalId, BTreeMap<WrappingKeySlotId, LinuxSecretServiceSlotRecord>>,
    #[cfg(test)]
    pub(super) injected_faults: VecDeque<InjectedBackendFault>,
}

struct ProvisionalWriteInput<'a> {
    principal: &'a PrincipalId,
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    prepared_sealed: Option<SealedSlotMaterial>,
}

pub(super) fn apply_irreversible_mutation_locked(
    state: &mut LinuxSecretServiceBackendState,
    plan_params: &CredentialStoreStagePlanParams,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    prepared_sealed: Option<SealedSlotMaterial>,
) -> Result<(), BackendSlotOpError> {
    let principal = plan_params.holder_principal();
    let expected_width = plan_params.expected_width();

    match plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(single) => match single {
            SingleSlotOperationPlan::StoreWrappingKey { target_slot_id, .. } => {
                apply_provisional_write(
                    state,
                    ProvisionalWriteInput {
                        principal,
                        target_slot_id,
                        expected_width,
                        stage_key,
                        fencing_token,
                        prepared_sealed,
                    },
                )
            }
            SingleSlotOperationPlan::FinalizeWrappingKey { target_slot_id, .. } => apply_finalize(
                state,
                principal,
                target_slot_id,
                expected_width,
                fencing_token,
            ),
            SingleSlotOperationPlan::CompensateWrappingKey { target_slot_id, .. } => {
                apply_compensate(
                    state,
                    principal,
                    target_slot_id,
                    expected_width,
                    stage_key,
                    fencing_token,
                )
            }
            SingleSlotOperationPlan::LoadWrappingKey { target_slot_id, .. } => {
                Err(BackendSlotOpError::PreEffectCause(
                    LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                        slot_id: target_slot_id,
                        expected_state: Some(WrappingKeySlotLifecycleState::Active),
                        observed_state: None,
                        fencing_token: Some(fencing_token),
                    },
                ))
            }
        },
        CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
            SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                let origin_id = slot_pair.origin_slot_id();
                let target_id = slot_pair.target_slot_id();
                let origin_ok = state
                    .slots
                    .get(principal)
                    .and_then(|map| map.get(&origin_id))
                    .map(|rec| {
                        (
                            rec.lifecycle_state,
                            rec.wrapping_key_width,
                            rec.recorded_fencing_token,
                        )
                    });
                match origin_ok {
                    None => Err(BackendSlotOpError::PreEffectCause(
                        LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                            slot_id: origin_id,
                            expected_state: Some(WrappingKeySlotLifecycleState::Active),
                            observed_state: None,
                            fencing_token: Some(fencing_token),
                        },
                    )),
                    Some((observed_state, width, recorded_token)) => {
                        if observed_state != WrappingKeySlotLifecycleState::Active {
                            return Err(BackendSlotOpError::PreEffectCause(
                                LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                                    slot_id: origin_id,
                                    expected_state: Some(WrappingKeySlotLifecycleState::Active),
                                    observed_state: Some(observed_state),
                                    fencing_token: recorded_token,
                                },
                            ));
                        }
                        if width != expected_width {
                            return Err(BackendSlotOpError::PreEffectCause(
                                LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                                    width_class: Some(width),
                                },
                            ));
                        }
                        apply_provisional_write(
                            state,
                            ProvisionalWriteInput {
                                principal,
                                target_slot_id: target_id,
                                expected_width,
                                stage_key,
                                fencing_token,
                                prepared_sealed,
                            },
                        )
                    }
                }
            }
            SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => apply_retire(
                state,
                principal,
                slot_pair.origin_slot_id(),
                slot_pair.target_slot_id(),
                expected_width,
                fencing_token,
            ),
        },
    }
}

fn check_fencing(
    slot_id: WrappingKeySlotId,
    presented: FencingToken,
    recorded: Option<FencingToken>,
) -> Result<(), BackendSlotOpError> {
    if let Some(existing) = recorded
        && presented < existing
    {
        return Err(BackendSlotOpError::PreEffectCause(
            LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                slot_id,
                expected_state: None,
                observed_state: None,
                fencing_token: Some(presented),
            },
        ));
    }
    Ok(())
}

fn apply_provisional_write(
    state: &mut LinuxSecretServiceBackendState,
    input: ProvisionalWriteInput<'_>,
) -> Result<(), BackendSlotOpError> {
    let existing = state
        .slots
        .get_mut(input.principal)
        .and_then(|map| map.get_mut(&input.target_slot_id));
    if let Some(record) = existing {
        check_fencing(
            input.target_slot_id,
            input.fencing_token,
            record.recorded_fencing_token,
        )?;
        if record.owner_stage_key == Some(input.stage_key)
            && record.lifecycle_state == WrappingKeySlotLifecycleState::Provisional
            && record.wrapping_key_width == input.expected_width
        {
            record.recorded_fencing_token = Some(input.fencing_token);
            return Ok(());
        }
        return Err(BackendSlotOpError::PreEffectCause(
            LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                slot_id: input.target_slot_id,
                expected_state: None,
                observed_state: Some(record.lifecycle_state),
                fencing_token: record.recorded_fencing_token,
            },
        ));
    }
    let Some(sealed_material) = input.prepared_sealed else {
        return Err(BackendSlotOpError::BackendFailure(
            LinuxSecretServiceBackendFailureKind::CorruptedStoredMaterial,
        ));
    };
    let _ = state
        .slots
        .entry(input.principal.clone())
        .or_default()
        .insert(
            input.target_slot_id,
            LinuxSecretServiceSlotRecord {
                wrapping_key_width: input.expected_width,
                lifecycle_state: WrappingKeySlotLifecycleState::Provisional,
                recorded_fencing_token: Some(input.fencing_token),
                owner_stage_key: Some(input.stage_key),
                sealed_material: Some(sealed_material),
            },
        );
    Ok(())
}

fn apply_finalize(
    state: &mut LinuxSecretServiceBackendState,
    principal: &PrincipalId,
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    fencing_token: FencingToken,
) -> Result<(), BackendSlotOpError> {
    let Some(record) = state
        .slots
        .get_mut(principal)
        .and_then(|map| map.get_mut(&target_slot_id))
    else {
        return Err(BackendSlotOpError::PreEffectCause(
            LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                slot_id: target_slot_id,
                expected_state: Some(WrappingKeySlotLifecycleState::Provisional),
                observed_state: None,
                fencing_token: Some(fencing_token),
            },
        ));
    };
    check_fencing(target_slot_id, fencing_token, record.recorded_fencing_token)?;
    if record.wrapping_key_width != expected_width {
        return Err(BackendSlotOpError::PreEffectCause(
            LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                width_class: Some(record.wrapping_key_width),
            },
        ));
    }
    match record.lifecycle_state {
        WrappingKeySlotLifecycleState::Provisional | WrappingKeySlotLifecycleState::Active => {
            record.lifecycle_state = WrappingKeySlotLifecycleState::Active;
            record.recorded_fencing_token = Some(fencing_token);
            Ok(())
        }
        observed @ (WrappingKeySlotLifecycleState::CompensatedRemoved
        | WrappingKeySlotLifecycleState::Retired) => Err(BackendSlotOpError::PreEffectCause(
            LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                slot_id: target_slot_id,
                expected_state: Some(WrappingKeySlotLifecycleState::Provisional),
                observed_state: Some(observed),
                fencing_token: record.recorded_fencing_token,
            },
        )),
    }
}

fn apply_compensate(
    state: &mut LinuxSecretServiceBackendState,
    principal: &PrincipalId,
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
) -> Result<(), BackendSlotOpError> {
    let existing = state
        .slots
        .get_mut(principal)
        .and_then(|map| map.get_mut(&target_slot_id));
    match existing {
        None => {
            let _ = state.slots.entry(principal.clone()).or_default().insert(
                target_slot_id,
                LinuxSecretServiceSlotRecord {
                    wrapping_key_width: expected_width,
                    lifecycle_state: WrappingKeySlotLifecycleState::CompensatedRemoved,
                    recorded_fencing_token: Some(fencing_token),
                    owner_stage_key: Some(stage_key),
                    sealed_material: None,
                },
            );
            Ok(())
        }
        Some(record) => {
            check_fencing(target_slot_id, fencing_token, record.recorded_fencing_token)?;
            if record.wrapping_key_width != expected_width {
                return Err(BackendSlotOpError::PreEffectCause(
                    LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                        width_class: Some(record.wrapping_key_width),
                    },
                ));
            }
            match record.lifecycle_state {
                WrappingKeySlotLifecycleState::Provisional
                | WrappingKeySlotLifecycleState::CompensatedRemoved => {
                    if let Some(material) = record.sealed_material.take() {
                        drop(material);
                    }
                    record.lifecycle_state = WrappingKeySlotLifecycleState::CompensatedRemoved;
                    record.recorded_fencing_token = Some(fencing_token);
                    Ok(())
                }
                observed @ (WrappingKeySlotLifecycleState::Active
                | WrappingKeySlotLifecycleState::Retired) => {
                    Err(BackendSlotOpError::PreEffectCause(
                        LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                            slot_id: target_slot_id,
                            expected_state: Some(WrappingKeySlotLifecycleState::Provisional),
                            observed_state: Some(observed),
                            fencing_token: record.recorded_fencing_token,
                        },
                    ))
                }
            }
        }
    }
}

fn apply_retire(
    state: &mut LinuxSecretServiceBackendState,
    principal: &PrincipalId,
    origin_slot_id: WrappingKeySlotId,
    replacement_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    fencing_token: FencingToken,
) -> Result<(), BackendSlotOpError> {
    let replacement = state
        .slots
        .get(principal)
        .and_then(|map| map.get(&replacement_slot_id))
        .map(|rec| {
            (
                rec.lifecycle_state,
                rec.wrapping_key_width,
                rec.recorded_fencing_token,
            )
        });
    match replacement {
        Some((WrappingKeySlotLifecycleState::Active, width, _)) if width == expected_width => {}
        Some((observed, width, recorded_token)) => {
            if width != expected_width {
                return Err(BackendSlotOpError::PreEffectCause(
                    LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                        width_class: Some(width),
                    },
                ));
            }
            return Err(BackendSlotOpError::PreEffectCause(
                LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                    slot_id: replacement_slot_id,
                    expected_state: Some(WrappingKeySlotLifecycleState::Active),
                    observed_state: Some(observed),
                    fencing_token: recorded_token,
                },
            ));
        }
        None => {
            return Err(BackendSlotOpError::PreEffectCause(
                LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                    slot_id: replacement_slot_id,
                    expected_state: Some(WrappingKeySlotLifecycleState::Active),
                    observed_state: None,
                    fencing_token: Some(fencing_token),
                },
            ));
        }
    }

    let Some(origin) = state
        .slots
        .get_mut(principal)
        .and_then(|map| map.get_mut(&origin_slot_id))
    else {
        return Err(BackendSlotOpError::PreEffectCause(
            LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                slot_id: origin_slot_id,
                expected_state: Some(WrappingKeySlotLifecycleState::Active),
                observed_state: None,
                fencing_token: Some(fencing_token),
            },
        ));
    };
    check_fencing(origin_slot_id, fencing_token, origin.recorded_fencing_token)?;
    if origin.wrapping_key_width != expected_width {
        return Err(BackendSlotOpError::PreEffectCause(
            LinuxSecretServicePreEffectCause::WrappingKeyWidthRejected {
                width_class: Some(origin.wrapping_key_width),
            },
        ));
    }
    match origin.lifecycle_state {
        WrappingKeySlotLifecycleState::Active | WrappingKeySlotLifecycleState::Retired => {
            if let Some(material) = origin.sealed_material.take() {
                drop(material);
            }
            origin.lifecycle_state = WrappingKeySlotLifecycleState::Retired;
            origin.recorded_fencing_token = Some(fencing_token);
            Ok(())
        }
        observed @ (WrappingKeySlotLifecycleState::Provisional
        | WrappingKeySlotLifecycleState::CompensatedRemoved) => {
            Err(BackendSlotOpError::PreEffectCause(
                LinuxSecretServicePreEffectCause::SlotLifecycleViolation {
                    slot_id: origin_slot_id,
                    expected_state: Some(WrappingKeySlotLifecycleState::Active),
                    observed_state: Some(observed),
                    fencing_token: origin.recorded_fencing_token,
                },
            ))
        }
    }
}
