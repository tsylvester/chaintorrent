//! Pre-lease holding admissibility, LRU voluntary eviction selection, and locator merging for [`super`].

use protocol_products::deployment_identity::DeploymentId;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use crate::declaration::{
    MAX_EVICTED_ROOTS_PER_CALL, MAX_OBJECT_SWARM_LOCATORS, SeedHostCustodyState,
    SeedHostDeclaration, SeedHostDeclarationError, SeedHostEvictionPolicy, SeedHostHoldingKind,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostPlanParams, SeedHostQuotaAdditionParams,
    SeedHostSingleUseTicket,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostHoldingConflictDetail,
    SeedHostHoldingConflictDetailParams, SeedHostHoldingConflictState, SeedHostHoldingRoleMetadata,
    SeedHostInfallibleCause, SeedHostPreEffectDisposition, SeedHostRecoverableValueRefusal,
    SeedHostSlotBoundary,
};

use super::interface_substitute::{
    EvictableLruSelection, HoldingMapKey, MergeLocatorsReturn, MutationAdmissibilityReturn,
    PendingStageAction, StoredHoldingBaseline, SubstituteCustodyState,
};

pub(super) fn merge_distinct_locators(
    existing: &[SwarmLocatorProduct],
    incoming: &[SwarmLocatorProduct],
) -> MergeLocatorsReturn {
    let mut merged = existing.to_vec();
    for loc in incoming {
        if !merged.contains(loc) {
            merged.push(loc.clone());
        }
    }
    if merged.len() > MAX_OBJECT_SWARM_LOCATORS {
        return Err(merged.len());
    }
    Ok(merged)
}

pub(super) fn role_metadata_for(
    object_role: SeedHostObjectRole,
    baseline: Option<&StoredHoldingBaseline>,
) -> SeedHostHoldingRoleMetadata {
    match object_role {
        SeedHostObjectRole::Ciphertext => SeedHostHoldingRoleMetadata::Ciphertext {
            expected_geometry_form: baseline.and_then(|b| {
                b.piece_geometry
                    .as_ref()
                    .map(protocol_products::piece_geometry::PieceGeometryProduct::form)
            }),
        },
        SeedHostObjectRole::Sidecar => SeedHostHoldingRoleMetadata::Sidecar {
            parameter_set_digest: baseline.and_then(|b| b.parameter_set_digest.clone()),
        },
    }
}

pub(super) fn holding_conflict_error(
    declaration: &SeedHostDeclaration,
    operation: SeedHostOperationKind,
    detail: SeedHostHoldingConflictDetail,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(declaration.member_id()),
            refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(detail)),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: ticket,
            },
        },
    })
}

pub(super) fn select_evictable_voluntary_lru_prefix(
    state: &SubstituteCustodyState,
    plan_params: SeedHostPlanParams,
    additional_bytes: u64,
    exclude_key: Option<HoldingMapKey>,
) -> EvictableLruSelection {
    let quota = plan_params.capacity_quota();
    let current_total = state.obligated_bytes.saturating_add(state.voluntary_bytes);
    if quota
        .admits_additional_bytes(SeedHostQuotaAdditionParams {
            current_total_bytes: current_total,
            additional_bytes,
        })
        .unwrap_or(false)
    {
        return Some(Vec::new());
    }
    if plan_params.eviction_policy() == SeedHostEvictionPolicy::RefuseOverQuota {
        return None;
    }
    let Some(limit) = quota.max_bytes() else {
        return Some(Vec::new());
    };
    if additional_bytes > limit {
        return None;
    }
    let mut candidates: Vec<(u64, HoldingMapKey, u64)> = state
        .holdings
        .iter()
        .filter(|&(key, entry)| {
            Some(*key) != exclude_key
                && entry.active.holding_kind.admits_eviction()
                && entry.active.custody_state != SeedHostCustodyState::Provisional
                && entry.active.custody_state != SeedHostCustodyState::ResumingTransfer
                && !entry.pending_provisional_eviction
        })
        .map(|(key, entry)| {
            (
                entry.active.lru_sequence,
                *key,
                entry.active.total_byte_length,
            )
        })
        .collect();
    candidates.sort_by_key(|&(seq, key, _)| (seq, key));

    let mut running_total = current_total;
    let mut selected = Vec::new();
    for (_, key, bytes) in candidates {
        if selected.len() >= MAX_EVICTED_ROOTS_PER_CALL {
            break;
        }
        selected.push(key);
        running_total = running_total.saturating_sub(bytes);
        if quota
            .admits_additional_bytes(SeedHostQuotaAdditionParams {
                current_total_bytes: running_total,
                additional_bytes,
            })
            .unwrap_or(false)
        {
            return Some(selected);
        }
    }
    None
}

pub(super) fn check_mutation_admissibility(
    declaration: &SeedHostDeclaration,
    state: &SubstituteCustodyState,
    plan_params: SeedHostPlanParams,
    action: &PendingStageAction,
    ticket_deployment_id: Option<&DeploymentId>,
    ticket: Option<SeedHostSingleUseTicket>,
) -> MutationAdmissibilityReturn {
    let member_id = declaration.member_id();
    let operation = plan_params.operation();

    match action {
        PendingStageAction::PinCustody(spec) => {
            let key = (spec.object_role, spec.root);
            if let Some((&(_, existing_root), existing_entry)) = state
                .holdings
                .iter()
                .find(|&(&(role, root), _)| root == spec.root && role != spec.object_role)
            {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(
                            spec.object_role,
                            Some(&existing_entry.active),
                        ),
                        target_root: existing_root,
                        deployment_id: existing_entry.active.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state: SeedHostHoldingConflictState::ImmutableMetadataMismatch {
                            current_holding_kind: Some(existing_entry.active.holding_kind),
                            current_custody_state: Some(existing_entry.active.custody_state),
                        },
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            }

            let incoming_dep = spec.deployment_id.as_ref().or(ticket_deployment_id);
            if let Some(existing_entry) = state.holdings.get(&key) {
                let ex = &existing_entry.active;
                let dep_conflict = matches!(
                    (&ex.deployment_id, incoming_dep),
                    (Some(a), Some(b)) if a != b
                );
                let geom_conflict = ex.piece_geometry != spec.piece_geometry;
                let psd_conflict = ex.parameter_set_digest != spec.parameter_set_digest;
                let len_conflict = ex.total_byte_length != spec.total_byte_length;
                if dep_conflict || geom_conflict || psd_conflict || len_conflict {
                    let detail =
                        SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                            role_metadata: role_metadata_for(spec.object_role, Some(ex)),
                            target_root: spec.root,
                            deployment_id: ex.deployment_id.clone(),
                            expected_locator_shape: None,
                            conflict_state:
                                SeedHostHoldingConflictState::ImmutableMetadataMismatch {
                                    current_holding_kind: Some(ex.holding_kind),
                                    current_custody_state: Some(ex.custody_state),
                                },
                        });
                    return Err(holding_conflict_error(
                        declaration,
                        operation,
                        detail,
                        ticket,
                    ));
                }
                if let Err(count) = merge_distinct_locators(&ex.locators, &spec.locators) {
                    tracing::warn!(
                        setting = "declaration.max_object_swarm_locators",
                        max_object_swarm_locators = MAX_OBJECT_SWARM_LOCATORS,
                        actual_locator_count = count,
                        "merged locators exceeded declaration ceiling"
                    );
                    return Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                            member_id: Some(member_id),
                            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                                slot: Some(SeedHostSlotBoundary::Input(
                                    crate::declaration::SeedHostInputSlot::Locator,
                                )),
                                source: Box::new(SeedHostBoundaryError::Declaration(
                                    SeedHostDeclarationError::LocatorCountExceedsMaximum {
                                        actual_count: count,
                                        max_count: MAX_OBJECT_SWARM_LOCATORS,
                                    },
                                )),
                            },
                            custody: SeedHostDispositionCustody::PreEffect {
                                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                                unconsumed_single_use_ticket: ticket,
                            },
                        },
                    }));
                }
            } else {
                let can_fit = select_evictable_voluntary_lru_prefix(
                    state,
                    plan_params,
                    spec.total_byte_length,
                    Some(key),
                )
                .is_some();
                if !can_fit {
                    tracing::warn!(
                        setting = "plan_params.capacity_quota",
                        quota_mode = plan_params.capacity_quota().mode().name(),
                        max_bytes = plan_params.capacity_quota().max_bytes(),
                        obligated_bytes = state.obligated_bytes,
                        voluntary_bytes = state.voluntary_bytes,
                        requested_additional_bytes = spec.total_byte_length,
                        "pin_custody refused over capacity quota"
                    );
                    return Err(SeedHostError::new(SeedHostErrorParams {
                        operation: Some(operation),
                        cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                            member_id: Some(member_id),
                            refusal: SeedHostRecoverableValueRefusal::CapacityQuotaExceeded {
                                quota: plan_params.capacity_quota(),
                                obligated_bytes: state.obligated_bytes,
                                voluntary_bytes: state.voluntary_bytes,
                                requested_additional_bytes: spec.total_byte_length,
                            },
                            unconsumed_single_use_ticket: ticket,
                        },
                    }));
                }
            }
            Ok(ticket)
        }
        PendingStageAction::FinalizeCustody(spec) => {
            let key = (spec.object_role, spec.root);
            let Some(entry) = state.holdings.get(&key) else {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, None),
                        target_root: spec.root,
                        deployment_id: None,
                        expected_locator_shape: None,
                        conflict_state: SeedHostHoldingConflictState::HoldingNotFound,
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            };
            if entry.active.custody_state == SeedHostCustodyState::ResumingTransfer {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, Some(&entry.active)),
                        target_root: spec.root,
                        deployment_id: entry.active.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state:
                            SeedHostHoldingConflictState::InvalidCustodyStateTransition {
                                current_holding_kind: Some(entry.active.holding_kind),
                                current_custody_state: Some(entry.active.custody_state),
                            },
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            }
            Ok(ticket)
        }
        PendingStageAction::CompensateCustody(spec) => {
            let key = (spec.object_role, spec.root);
            if let Some(entry) = state.holdings.get(&key)
                && entry.active.custody_state != SeedHostCustodyState::Provisional
                && !entry.pending_provisional_eviction
            {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, Some(&entry.active)),
                        target_root: spec.root,
                        deployment_id: entry.active.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state:
                            SeedHostHoldingConflictState::InvalidCustodyStateTransition {
                                current_holding_kind: Some(entry.active.holding_kind),
                                current_custody_state: Some(entry.active.custody_state),
                            },
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            }
            Ok(ticket)
        }
        PendingStageAction::UpdateHoldingPolicy(spec) => {
            let key = (spec.object_role, spec.root);
            let Some(entry) = state.holdings.get(&key) else {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, None),
                        target_root: spec.root,
                        deployment_id: None,
                        expected_locator_shape: None,
                        conflict_state: SeedHostHoldingConflictState::HoldingNotFound,
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            };
            let ex = &entry.active;
            if ex.custody_state == SeedHostCustodyState::ResumingTransfer {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, Some(ex)),
                        target_root: spec.root,
                        deployment_id: ex.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state:
                            SeedHostHoldingConflictState::InvalidCustodyStateTransition {
                                current_holding_kind: Some(ex.holding_kind),
                                current_custody_state: Some(ex.custody_state),
                            },
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            }
            if ex.holding_kind == SeedHostHoldingKind::Obligated
                && spec.holding_kind == SeedHostHoldingKind::Voluntary
            {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, Some(ex)),
                        target_root: spec.root,
                        deployment_id: ex.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state:
                            SeedHostHoldingConflictState::ObligatedHoldingDowngradeForbidden {
                                current_custody_state: Some(ex.custody_state),
                            },
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            }
            let incoming_dep = spec.deployment_id.as_ref().or(ticket_deployment_id);
            if matches!((&ex.deployment_id, incoming_dep), (Some(a), Some(b)) if a != b) {
                let detail =
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, Some(ex)),
                        target_root: spec.root,
                        deployment_id: ex.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state: SeedHostHoldingConflictState::ImmutableMetadataMismatch {
                            current_holding_kind: Some(ex.holding_kind),
                            current_custody_state: Some(ex.custody_state),
                        },
                    });
                return Err(holding_conflict_error(
                    declaration,
                    operation,
                    detail,
                    ticket,
                ));
            }
            if let Err(count) = merge_distinct_locators(&ex.locators, &spec.locators) {
                tracing::warn!(
                    setting = "declaration.max_object_swarm_locators",
                    max_object_swarm_locators = MAX_OBJECT_SWARM_LOCATORS,
                    actual_locator_count = count,
                    "merged locators exceeded declaration ceiling on update_holding_policy"
                );
                return Err(SeedHostError::new(SeedHostErrorParams {
                    operation: Some(operation),
                    cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                        member_id: Some(member_id),
                        refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                            slot: Some(SeedHostSlotBoundary::Input(
                                crate::declaration::SeedHostInputSlot::Locator,
                            )),
                            source: Box::new(SeedHostBoundaryError::Declaration(
                                SeedHostDeclarationError::LocatorCountExceedsMaximum {
                                    actual_count: count,
                                    max_count: MAX_OBJECT_SWARM_LOCATORS,
                                },
                            )),
                        },
                        custody: SeedHostDispositionCustody::PreEffect {
                            disposition: SeedHostPreEffectDisposition::ValueRefusal,
                            unconsumed_single_use_ticket: ticket,
                        },
                    },
                }));
            }
            Ok(ticket)
        }
        PendingStageAction::EvictVoluntary(spec) => {
            if let Some(target_key) = spec.target_key
                && let Some(entry) = state.holdings.get(&target_key)
            {
                let ex = &entry.active;
                if !ex.holding_kind.admits_eviction() {
                    let detail =
                        SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                            role_metadata: role_metadata_for(target_key.0, Some(ex)),
                            target_root: target_key.1,
                            deployment_id: ex.deployment_id.clone(),
                            expected_locator_shape: None,
                            conflict_state:
                                SeedHostHoldingConflictState::ObligatedHoldingNonEvictable {
                                    current_custody_state: Some(ex.custody_state),
                                },
                        });
                    return Err(holding_conflict_error(
                        declaration,
                        operation,
                        detail,
                        ticket,
                    ));
                }
                if ex.custody_state == SeedHostCustodyState::Provisional
                    || ex.custody_state == SeedHostCustodyState::ResumingTransfer
                {
                    let detail =
                        SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                            role_metadata: role_metadata_for(target_key.0, Some(ex)),
                            target_root: target_key.1,
                            deployment_id: ex.deployment_id.clone(),
                            expected_locator_shape: None,
                            conflict_state:
                                SeedHostHoldingConflictState::InvalidCustodyStateTransition {
                                    current_holding_kind: Some(ex.holding_kind),
                                    current_custody_state: Some(ex.custody_state),
                                },
                        });
                    return Err(holding_conflict_error(
                        declaration,
                        operation,
                        detail,
                        ticket,
                    ));
                }
            }
            Ok(ticket)
        }
    }
}
