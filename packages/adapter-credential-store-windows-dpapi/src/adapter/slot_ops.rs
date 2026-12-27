//! Slot-lifecycle transition state machine and monotonic slot fencing for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use credential_store_port::declaration::{
    CredentialStoreOperationPlan, CredentialStoreStagePlanParams, SingleSlotOperationPlan,
    SlotTransitionOperationPlan, WrappingKeySlotId, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass,
};
use credential_store_port::port::{
    CredentialStoreObservedSlot, CredentialStoreOutput, CredentialStoreSlotObservation,
    SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
    SlotTransitionOperationKind, SlotTransitionReceiptParams,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;
use crate::error::{WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind};

use super::dpapi_backend::{DpapiBackendState, DpapiSlotRecord, ProtectedDpapiBlob};

pub(super) fn build_irreversible_output(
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
                    member_identifier: WINDOWS_DPAPI_IDENTIFIER,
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
                member_identifier: WINDOWS_DPAPI_IDENTIFIER,
                holder_principal,
                operation,
                slot_pair,
                wrapping_key_width,
                settled_fencing_token,
            })
        }
    }
}

pub(super) fn observe_slot(
    state: &DpapiBackendState,
    principal: &PrincipalId,
    slot_id: WrappingKeySlotId,
) -> CredentialStoreSlotObservation {
    match state.slots.get(principal).and_then(|map| map.get(&slot_id)) {
        None => CredentialStoreSlotObservation::Absent,
        Some(record) => CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
            wrapping_key_width: record.wrapping_key_width,
            lifecycle_state: record.lifecycle_state,
            recorded_fencing_token: record.recorded_fencing_token,
        }),
    }
}

pub(super) fn is_primary_slot_already_applied(
    state: &DpapiBackendState,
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
    slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    presented_token: FencingToken,
    recorded_token: Option<FencingToken>,
) -> Result<(), WindowsDpapiBackendDetail> {
    if let Some(recorded) = recorded_token
        && presented_token < recorded
    {
        return Err(WindowsDpapiBackendDetail {
            failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
            slot_id: Some(slot_id),
            expected_width: Some(expected_width),
            fencing_token: Some(presented_token),
            win32_error_code: None,
        });
    }
    Ok(())
}

fn check_slot_width(
    slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    actual_width: WrappingKeyWidthClass,
    fencing_token: FencingToken,
) -> Result<(), WindowsDpapiBackendDetail> {
    if actual_width != expected_width {
        return Err(WindowsDpapiBackendDetail {
            failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
            slot_id: Some(slot_id),
            expected_width: Some(expected_width),
            fencing_token: Some(fencing_token),
            win32_error_code: None,
        });
    }
    Ok(())
}

struct ProvisionalStageParams<'a> {
    principal: &'a PrincipalId,
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    prepared_blob: Option<ProtectedDpapiBlob>,
}

fn apply_provisional_stage(
    state: &mut DpapiBackendState,
    params: ProvisionalStageParams<'_>,
) -> Result<(), WindowsDpapiBackendDetail> {
    let ProvisionalStageParams {
        principal,
        target_slot_id,
        expected_width,
        stage_key,
        fencing_token,
        prepared_blob,
    } = params;
    if let Some(record) = state
        .slots
        .get(principal)
        .and_then(|map| map.get(&target_slot_id))
    {
        check_slot_fencing(
            target_slot_id,
            expected_width,
            fencing_token,
            record.recorded_fencing_token,
        )?;
        let is_idempotent_same_stage = record.lifecycle_state
            == WrappingKeySlotLifecycleState::Provisional
            && record.wrapping_key_width == expected_width
            && record.recorded_fencing_token == Some(fencing_token)
            && record.owner_stage_key == Some(stage_key);
        if is_idempotent_same_stage {
            drop(prepared_blob);
            return Ok(());
        }
        return Err(WindowsDpapiBackendDetail {
            failure_kind: WindowsDpapiBackendFailureKind::SlotAlreadyExists,
            slot_id: Some(target_slot_id),
            expected_width: Some(expected_width),
            fencing_token: Some(fencing_token),
            win32_error_code: None,
        });
    }

    let _ = state.slots.entry(principal.clone()).or_default().insert(
        target_slot_id,
        DpapiSlotRecord {
            wrapping_key_width: expected_width,
            lifecycle_state: WrappingKeySlotLifecycleState::Provisional,
            recorded_fencing_token: Some(fencing_token),
            owner_stage_key: Some(stage_key),
            protected_blob: prepared_blob,
        },
    );
    Ok(())
}

pub(super) fn apply_irreversible_slot_mutation(
    state: &mut DpapiBackendState,
    plan_params: &CredentialStoreStagePlanParams,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    prepared_blob: Option<ProtectedDpapiBlob>,
) -> Result<(), WindowsDpapiBackendDetail> {
    let principal = plan_params.holder_principal();
    let expected_width = plan_params.expected_width();

    match plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(single) => match single {
            SingleSlotOperationPlan::StoreWrappingKey { target_slot_id, .. } => {
                apply_provisional_stage(
                    state,
                    ProvisionalStageParams {
                        principal,
                        target_slot_id,
                        expected_width,
                        stage_key,
                        fencing_token,
                        prepared_blob,
                    },
                )
            }
            SingleSlotOperationPlan::FinalizeWrappingKey { target_slot_id, .. } => {
                let Some(record) = state
                    .slots
                    .get_mut(principal)
                    .and_then(|map| map.get_mut(&target_slot_id))
                else {
                    return Err(WindowsDpapiBackendDetail {
                        failure_kind: WindowsDpapiBackendFailureKind::SlotNotFound,
                        slot_id: Some(target_slot_id),
                        expected_width: Some(expected_width),
                        fencing_token: Some(fencing_token),
                        win32_error_code: None,
                    });
                };
                check_slot_fencing(
                    target_slot_id,
                    expected_width,
                    fencing_token,
                    record.recorded_fencing_token,
                )?;
                check_slot_width(
                    target_slot_id,
                    expected_width,
                    record.wrapping_key_width,
                    fencing_token,
                )?;
                match record.lifecycle_state {
                    WrappingKeySlotLifecycleState::Provisional
                    | WrappingKeySlotLifecycleState::Active => {
                        record.lifecycle_state = WrappingKeySlotLifecycleState::Active;
                        record.recorded_fencing_token = Some(fencing_token);
                        Ok(())
                    }
                    WrappingKeySlotLifecycleState::CompensatedRemoved
                    | WrappingKeySlotLifecycleState::Retired => Err(WindowsDpapiBackendDetail {
                        failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
                        slot_id: Some(target_slot_id),
                        expected_width: Some(expected_width),
                        fencing_token: Some(fencing_token),
                        win32_error_code: None,
                    }),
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
                            DpapiSlotRecord {
                                wrapping_key_width: expected_width,
                                lifecycle_state: WrappingKeySlotLifecycleState::CompensatedRemoved,
                                recorded_fencing_token: Some(fencing_token),
                                owner_stage_key: Some(stage_key),
                                protected_blob: None,
                            },
                        );
                        Ok(())
                    }
                    Some(record) => {
                        check_slot_fencing(
                            target_slot_id,
                            expected_width,
                            fencing_token,
                            record.recorded_fencing_token,
                        )?;
                        check_slot_width(
                            target_slot_id,
                            expected_width,
                            record.wrapping_key_width,
                            fencing_token,
                        )?;
                        match record.lifecycle_state {
                            WrappingKeySlotLifecycleState::Provisional
                            | WrappingKeySlotLifecycleState::CompensatedRemoved => {
                                record.lifecycle_state =
                                    WrappingKeySlotLifecycleState::CompensatedRemoved;
                                record.recorded_fencing_token = Some(fencing_token);
                                drop(record.protected_blob.take());
                                Ok(())
                            }
                            WrappingKeySlotLifecycleState::Active
                            | WrappingKeySlotLifecycleState::Retired => {
                                Err(WindowsDpapiBackendDetail {
                                    failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
                                    slot_id: Some(target_slot_id),
                                    expected_width: Some(expected_width),
                                    fencing_token: Some(fencing_token),
                                    win32_error_code: None,
                                })
                            }
                        }
                    }
                }
            }
            SingleSlotOperationPlan::LoadWrappingKey { target_slot_id, .. } => {
                Err(WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
                    slot_id: Some(target_slot_id),
                    expected_width: Some(expected_width),
                    fencing_token: Some(fencing_token),
                    win32_error_code: None,
                })
            }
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
                        return Err(WindowsDpapiBackendDetail {
                            failure_kind: WindowsDpapiBackendFailureKind::SlotNotFound,
                            slot_id: Some(prior_slot_id),
                            expected_width: Some(expected_width),
                            fencing_token: Some(fencing_token),
                            win32_error_code: None,
                        });
                    };
                    check_slot_fencing(
                        prior_slot_id,
                        expected_width,
                        fencing_token,
                        prior.recorded_fencing_token,
                    )?;
                    if prior.lifecycle_state != WrappingKeySlotLifecycleState::Active {
                        return Err(WindowsDpapiBackendDetail {
                            failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
                            slot_id: Some(prior_slot_id),
                            expected_width: Some(expected_width),
                            fencing_token: Some(fencing_token),
                            win32_error_code: None,
                        });
                    }
                }
                apply_provisional_stage(
                    state,
                    ProvisionalStageParams {
                        principal,
                        target_slot_id,
                        expected_width,
                        stage_key,
                        fencing_token,
                        prepared_blob,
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
                                replacement_slot_id,
                                expected_width,
                                fencing_token,
                                rep.recorded_fencing_token,
                            )?;
                        }
                        _ => {
                            return Err(WindowsDpapiBackendDetail {
                                failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
                                slot_id: Some(replacement_slot_id),
                                expected_width: Some(expected_width),
                                fencing_token: Some(fencing_token),
                                win32_error_code: None,
                            });
                        }
                    }
                }
                let Some(retired) = state
                    .slots
                    .get_mut(principal)
                    .and_then(|map| map.get_mut(&retired_slot_id))
                else {
                    return Err(WindowsDpapiBackendDetail {
                        failure_kind: WindowsDpapiBackendFailureKind::SlotNotFound,
                        slot_id: Some(retired_slot_id),
                        expected_width: Some(expected_width),
                        fencing_token: Some(fencing_token),
                        win32_error_code: None,
                    });
                };
                check_slot_fencing(
                    retired_slot_id,
                    expected_width,
                    fencing_token,
                    retired.recorded_fencing_token,
                )?;
                check_slot_width(
                    retired_slot_id,
                    expected_width,
                    retired.wrapping_key_width,
                    fencing_token,
                )?;
                match retired.lifecycle_state {
                    WrappingKeySlotLifecycleState::Active
                    | WrappingKeySlotLifecycleState::Retired => {
                        retired.lifecycle_state = WrappingKeySlotLifecycleState::Retired;
                        retired.recorded_fencing_token = Some(fencing_token);
                        drop(retired.protected_blob.take());
                        Ok(())
                    }
                    WrappingKeySlotLifecycleState::Provisional
                    | WrappingKeySlotLifecycleState::CompensatedRemoved => {
                        Err(WindowsDpapiBackendDetail {
                            failure_kind: WindowsDpapiBackendFailureKind::SlotStateConflict,
                            slot_id: Some(retired_slot_id),
                            expected_width: Some(expected_width),
                            fencing_token: Some(fencing_token),
                            win32_error_code: None,
                        })
                    }
                }
            }
        },
    }
}
