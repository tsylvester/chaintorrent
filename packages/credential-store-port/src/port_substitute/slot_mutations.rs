//! Keystore slot-lifecycle transition state machine, monotonic slot fencing enforcement, and deterministic [`CredentialStoreOutput`] construction for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOperationPlan,
    CredentialStoreStagePlanParams, SingleSlotOperationPlan, SlotTransitionOperationPlan,
    WrappingKeySlotId, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use crate::port::{
    CredentialStoreObservedSlot, CredentialStoreOutput, CredentialStoreSlotObservation,
    SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
    SlotTransitionOperationKind, SlotTransitionReceiptParams,
};

use super::interface::CredentialStoreSubstituteMemberError;
use super::interface_contract::InternalSlotMutationReturn;
use super::interface_substitute::{
    SealedKeystoreMaterial, SubstituteKeystoreSlotRecord, SubstituteKeystoreState,
};

pub(super) fn build_irreversible_output(
    member_identifier: CredentialStoreIdentifier,
    stage_plan_params: &CredentialStoreStagePlanParams,
    settled_fencing_token: FencingToken,
) -> CredentialStoreOutput {
    let holder_principal = stage_plan_params.holder_principal().clone();
    match stage_plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(single) => {
            let (operation, target_slot_id, wrapping_key_width) = match single {
                SingleSlotOperationPlan::StoreWrappingKey {
                    target_slot_id,
                    expected_width,
                    ..
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::FinalizeWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::FinalizeWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::CompensateWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::CompensateWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::LoadWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
            };
            CredentialStoreOutput::new_single_slot_irreversible(
                SingleSlotIrreversibleReceiptParams {
                    member_identifier,
                    holder_principal,
                    operation,
                    target_slot_id,
                    wrapping_key_width,
                    settled_fencing_token,
                },
            )
        }
        CredentialStoreOperationPlan::SlotTransition(transition) => {
            let (operation, slot_pair, wrapping_key_width) = match transition {
                SlotTransitionOperationPlan::RotateWrappingKey {
                    slot_pair,
                    expected_width,
                    ..
                } => (
                    SlotTransitionOperationKind::RotateWrappingKey,
                    slot_pair,
                    expected_width,
                ),
                SlotTransitionOperationPlan::RetireWrappingKey {
                    slot_pair,
                    expected_width,
                } => (
                    SlotTransitionOperationKind::RetireWrappingKey,
                    slot_pair,
                    expected_width,
                ),
            };
            CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
                member_identifier,
                holder_principal,
                operation,
                slot_pair,
                wrapping_key_width,
                settled_fencing_token,
            })
        }
    }
}

pub(super) fn observe_slot_under_state(
    state: &SubstituteKeystoreState,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
) -> CredentialStoreSlotObservation {
    match state
        .slots
        .get(principal)
        .and_then(|principal_map| principal_map.get(&slot_id))
    {
        None => CredentialStoreSlotObservation::Absent,
        Some(record) => CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
            wrapping_key_width: record.wrapping_key_width,
            lifecycle_state: record.lifecycle_state,
            recorded_fencing_token: record.recorded_fencing_token,
        }),
    }
}

pub(super) fn is_primary_slot_already_applied(
    state: &SubstituteKeystoreState,
    plan_params: &CredentialStoreStagePlanParams,
    active_fencing_token: FencingToken,
) -> bool {
    let principal = plan_params.holder_principal();
    let slot_id = plan_params.primary_target_slot_id();
    let expected_width = plan_params.expected_width();
    let expected_state = plan_params.operation_kind().resulting_slot_state();
    match state.slots.get(principal).and_then(|map| map.get(&slot_id)) {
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

fn check_slot_fencing(
    operation_kind: CredentialStoreOperationKind,
    slot_id: WrappingKeySlotId,
    presented_token: FencingToken,
    recorded_token: Option<FencingToken>,
) -> InternalSlotMutationReturn {
    if let Some(recorded) = recorded_token
        && presented_token < recorded
    {
        return Err(
            CredentialStoreSubstituteMemberError::SupersededSlotFencingToken {
                operation_kind,
                slot_id: Box::new(slot_id),
                presented_token,
                recorded_token: recorded,
            },
        );
    }
    Ok(())
}

fn check_slot_width(
    operation_kind: CredentialStoreOperationKind,
    slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    actual_width: WrappingKeyWidthClass,
) -> InternalSlotMutationReturn {
    if actual_width != expected_width {
        return Err(
            CredentialStoreSubstituteMemberError::SlotWrappingKeyWidthMismatch {
                operation_kind,
                slot_id: Box::new(slot_id),
                expected_width,
                actual_width,
            },
        );
    }
    Ok(())
}

fn erase_record_sealed_material(
    state: &mut SubstituteKeystoreState,
    record_material: &mut Option<SealedKeystoreMaterial>,
) {
    if let Some(material) = record_material.take() {
        drop(material);
        state.active_sealed_key_count = state.active_sealed_key_count.saturating_sub(1_u32);
        state.erased_sealed_key_count = state.erased_sealed_key_count.saturating_add(1_u32);
    }
}

pub(super) fn apply_irreversible_slot_mutation(
    state: &mut SubstituteKeystoreState,
    plan_params: &CredentialStoreStagePlanParams,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    prepared_sealed: Option<SealedKeystoreMaterial>,
) -> InternalSlotMutationReturn {
    let principal = plan_params.holder_principal();
    let operation_kind = plan_params.operation_kind();
    let expected_width = plan_params.expected_width();

    match plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(single) => match single {
            SingleSlotOperationPlan::StoreWrappingKey { target_slot_id, .. } => {
                apply_provisional_stage_params(
                    state,
                    ProvisionalStageWriteParams {
                        principal,
                        operation_kind,
                        target_slot_id,
                        expected_width,
                        stage_key,
                        fencing_token,
                        prepared_sealed,
                    },
                )
            }
            SingleSlotOperationPlan::FinalizeWrappingKey { target_slot_id, .. } => {
                let Some(record) = state
                    .slots
                    .get_mut(principal)
                    .and_then(|map| map.get_mut(&target_slot_id))
                else {
                    return Err(CredentialStoreSubstituteMemberError::SlotNotFound {
                        operation_kind,
                        slot_id: Box::new(target_slot_id),
                    });
                };
                check_slot_fencing(
                    operation_kind,
                    target_slot_id,
                    fencing_token,
                    record.recorded_fencing_token,
                )?;
                check_slot_width(
                    operation_kind,
                    target_slot_id,
                    expected_width,
                    record.wrapping_key_width,
                )?;
                match record.lifecycle_state {
                    WrappingKeySlotLifecycleState::Provisional
                    | WrappingKeySlotLifecycleState::Active => {
                        record.lifecycle_state = WrappingKeySlotLifecycleState::Active;
                        record.recorded_fencing_token = Some(fencing_token);
                        Ok(())
                    }
                    actual_state @ (WrappingKeySlotLifecycleState::CompensatedRemoved
                    | WrappingKeySlotLifecycleState::Retired) => Err(
                        CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                            operation_kind,
                            slot_id: Box::new(target_slot_id),
                            actual_state,
                        },
                    ),
                }
            }
            SingleSlotOperationPlan::CompensateWrappingKey { target_slot_id, .. } => {
                let existing = state
                    .slots
                    .get_mut(principal)
                    .and_then(|map| map.get_mut(&target_slot_id));
                match existing {
                    None => {
                        let _ = state.slots.entry(principal.clone()).or_default().insert(
                            target_slot_id,
                            SubstituteKeystoreSlotRecord {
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
                        check_slot_fencing(
                            operation_kind,
                            target_slot_id,
                            fencing_token,
                            record.recorded_fencing_token,
                        )?;
                        check_slot_width(
                            operation_kind,
                            target_slot_id,
                            expected_width,
                            record.wrapping_key_width,
                        )?;
                        let mut erased_material = match record.lifecycle_state {
                            WrappingKeySlotLifecycleState::Provisional
                            | WrappingKeySlotLifecycleState::CompensatedRemoved => {
                                record.lifecycle_state =
                                    WrappingKeySlotLifecycleState::CompensatedRemoved;
                                record.recorded_fencing_token = Some(fencing_token);
                                record.sealed_material.take()
                            }
                            actual_state @ (WrappingKeySlotLifecycleState::Active
                            | WrappingKeySlotLifecycleState::Retired) => {
                                return Err(
                                    CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                                        operation_kind,
                                        slot_id: Box::new(target_slot_id),
                                        actual_state,
                                    },
                                );
                            }
                        };
                        erase_record_sealed_material(state, &mut erased_material);
                        Ok(())
                    }
                }
            }
            SingleSlotOperationPlan::LoadWrappingKey { target_slot_id, .. } => Err(
                CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                    operation_kind,
                    slot_id: Box::new(target_slot_id),
                    actual_state: WrappingKeySlotLifecycleState::Active,
                },
            ),
        },
        CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
            SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                let prior_slot_id = slot_pair.origin_slot_id();
                let target_slot_id = slot_pair.target_slot_id();
                {
                    let Some(prior) = state
                        .slots
                        .get(principal)
                        .and_then(|map| map.get(&prior_slot_id))
                    else {
                        return Err(CredentialStoreSubstituteMemberError::SlotNotFound {
                            operation_kind,
                            slot_id: Box::new(prior_slot_id),
                        });
                    };
                    check_slot_fencing(
                        operation_kind,
                        prior_slot_id,
                        fencing_token,
                        prior.recorded_fencing_token,
                    )?;
                    if prior.lifecycle_state != WrappingKeySlotLifecycleState::Active {
                        return Err(
                            CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                                operation_kind,
                                slot_id: Box::new(prior_slot_id),
                                actual_state: prior.lifecycle_state,
                            },
                        );
                    }
                }
                apply_provisional_stage_params(
                    state,
                    ProvisionalStageWriteParams {
                        principal,
                        operation_kind,
                        target_slot_id,
                        expected_width,
                        stage_key,
                        fencing_token,
                        prepared_sealed,
                    },
                )
            }
            SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                let retired_slot_id = slot_pair.origin_slot_id();
                let replacement_slot_id = slot_pair.target_slot_id();
                {
                    let replacement = state
                        .slots
                        .get(principal)
                        .and_then(|map| map.get(&replacement_slot_id));
                    match replacement {
                        Some(rep)
                            if rep.lifecycle_state == WrappingKeySlotLifecycleState::Active =>
                        {
                            check_slot_fencing(
                                operation_kind,
                                replacement_slot_id,
                                fencing_token,
                                rep.recorded_fencing_token,
                            )?;
                        }
                        other => {
                            return Err(
                                CredentialStoreSubstituteMemberError::ReplacementSlotNotActive {
                                    retired_slot_id: Box::new(retired_slot_id),
                                    replacement_slot_id: Box::new(replacement_slot_id),
                                    replacement_state: other.map(|r| r.lifecycle_state),
                                },
                            );
                        }
                    }
                }
                let Some(retired) = state
                    .slots
                    .get_mut(principal)
                    .and_then(|map| map.get_mut(&retired_slot_id))
                else {
                    return Err(CredentialStoreSubstituteMemberError::SlotNotFound {
                        operation_kind,
                        slot_id: Box::new(retired_slot_id),
                    });
                };
                check_slot_fencing(
                    operation_kind,
                    retired_slot_id,
                    fencing_token,
                    retired.recorded_fencing_token,
                )?;
                check_slot_width(
                    operation_kind,
                    retired_slot_id,
                    expected_width,
                    retired.wrapping_key_width,
                )?;
                let mut erased_material = match retired.lifecycle_state {
                    WrappingKeySlotLifecycleState::Active
                    | WrappingKeySlotLifecycleState::Retired => {
                        retired.lifecycle_state = WrappingKeySlotLifecycleState::Retired;
                        retired.recorded_fencing_token = Some(fencing_token);
                        retired.sealed_material.take()
                    }
                    actual_state @ (WrappingKeySlotLifecycleState::Provisional
                    | WrappingKeySlotLifecycleState::CompensatedRemoved) => {
                        return Err(
                            CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                                operation_kind,
                                slot_id: Box::new(retired_slot_id),
                                actual_state,
                            },
                        );
                    }
                };
                erase_record_sealed_material(state, &mut erased_material);
                Ok(())
            }
        },
    }
}

struct ProvisionalStageWriteParams<'a> {
    principal: &'a PrincipalId,
    operation_kind: CredentialStoreOperationKind,
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    prepared_sealed: Option<SealedKeystoreMaterial>,
}

fn apply_provisional_stage_params(
    state: &mut SubstituteKeystoreState,
    params: ProvisionalStageWriteParams<'_>,
) -> InternalSlotMutationReturn {
    let ProvisionalStageWriteParams {
        principal,
        operation_kind,
        target_slot_id,
        expected_width,
        stage_key,
        fencing_token,
        prepared_sealed,
    } = params;
    let existing = state
        .slots
        .get(principal)
        .and_then(|map| map.get(&target_slot_id));
    if let Some(record) = existing {
        check_slot_fencing(
            operation_kind,
            target_slot_id,
            fencing_token,
            record.recorded_fencing_token,
        )?;
        let is_idempotent_same_stage = record.lifecycle_state
            == WrappingKeySlotLifecycleState::Provisional
            && record.wrapping_key_width == expected_width
            && record.recorded_fencing_token == Some(fencing_token)
            && record.owner_stage_key == Some(stage_key);
        if is_idempotent_same_stage {
            drop(prepared_sealed);
            return Ok(());
        }
        return Err(CredentialStoreSubstituteMemberError::SlotAlreadyOccupied {
            operation_kind,
            slot_id: Box::new(target_slot_id),
            existing_state: record.lifecycle_state,
        });
    }

    let has_sealed = prepared_sealed.is_some();
    let _ = state.slots.entry(principal.clone()).or_default().insert(
        target_slot_id,
        SubstituteKeystoreSlotRecord {
            wrapping_key_width: expected_width,
            lifecycle_state: WrappingKeySlotLifecycleState::Provisional,
            recorded_fencing_token: Some(fencing_token),
            owner_stage_key: Some(stage_key),
            sealed_material: prepared_sealed,
        },
    );
    if has_sealed {
        state.active_sealed_key_count = state.active_sealed_key_count.saturating_add(1_u32);
    }
    Ok(())
}
