//! `ResumeByKey` acceptance, pre-lease holding/quota/LRU admissibility checks, and re-exports of
//! shared product-decoding helpers from [`super::invoke_helpers`].

use std::collections::BTreeSet;

use seed_host_port::acceptance::{
    SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload,
    SeedHostCompositionRefusal, accept_seed_host,
};
use seed_host_port::declaration::{
    MAX_EVICTED_ROOTS_PER_CALL, SeedHostCustodyState, SeedHostDeclaration, SeedHostEvictionPolicy,
    SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputForm,
    SeedHostInputFormConstructorParams, SeedHostInputSlot, SeedHostObjectRole,
    SeedHostOperationKind, SeedHostOutputForm, SeedHostOutputFormConstructorParams,
    SeedHostPlanParams, SeedHostQuotaAdditionParams, SeedHostSingleUseTicket,
};
use seed_host_port::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostHoldingConflictDetail,
    SeedHostHoldingConflictDetailParams, SeedHostHoldingConflictState, SeedHostHoldingRoleMetadata,
    SeedHostInfallibleCause, SeedHostPreEffectDisposition, SeedHostRecoverableValueRefusal,
};
use tracing::Span;

use crate::settings::OwnedSeedHostSettingsField;

use super::interface::{
    HoldingMapKey, OwnedCoordinationState, OwnedHoldingBaseline, OwnedPendingStageAction,
};
pub(super) use super::invoke_helpers::{
    boundary_value_refusal, decode_merkle_root_product, derive_fingerprint_key,
    encode_root_product, map_composition_refusal, synthesize_emitted_locator,
    validate_locators_against_root, validate_optional_ticket,
};
use super::telemetry::emit_quota_or_eviction_event;

pub(super) fn accept_resume_by_key(
    invoke_span: &Span,
    declaration: &SeedHostDeclaration,
    plan_params: SeedHostPlanParams,
) -> Result<SeedHostOutputForm, SeedHostError> {
    let operation = plan_params.operation();
    if matches!(
        operation,
        SeedHostOperationKind::ChallengeCustody | SeedHostOperationKind::InspectArchive
    ) {
        return Err(SeedHostError::new(SeedHostErrorParams {
            operation: Some(operation),
            cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                member_id: Some(SeedHostIdentifier::Owned),
                refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                    slot: SeedHostInputSlot::TargetRoot,
                },
                unconsumed_single_use_ticket: None,
            },
        }));
    }
    let input_form = SeedHostInputForm::try_new(SeedHostInputFormConstructorParams {
        target_root_form: None,
        deployment_id_form: None,
        parameter_set_digest_form: None,
        piece_geometry_form: None,
        outboard_form: None,
        verified_slice_form: None,
        locator_form: None,
        challenge_request_form: None,
        single_use_ticket_form: None,
    })
    .map_err(|e| {
        boundary_value_refusal(operation, None, SeedHostBoundaryError::Declaration(e), None)
    })?;
    match accept_seed_host(
        &SeedHostAcceptanceDeps,
        SeedHostAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        SeedHostAcceptancePayload { input_form },
    ) {
        Ok(form) => Ok(form),
        Err(SeedHostCompositionRefusal::Declaration(_)) => {
            let scope = declaration.authority_scope();
            if !scope.admitted_operations().contains(&operation) {
                return Err(map_composition_refusal(
                    invoke_span,
                    plan_params,
                    SeedHostCompositionRefusal::OperationNotAdmittedByScope {
                        member_id: SeedHostIdentifier::Owned,
                        operation,
                    },
                    None,
                ));
            }
            let within_quota = match (
                plan_params.capacity_quota().max_bytes(),
                scope.max_capacity_quota().max_bytes(),
            ) {
                (_, None) => true,
                (Some(req), Some(max)) => req <= max,
                (None, Some(_)) => false,
            };
            if !within_quota {
                return Err(map_composition_refusal(
                    invoke_span,
                    plan_params,
                    SeedHostCompositionRefusal::CapacityQuotaExceedsAuthorityCeiling {
                        member_id: SeedHostIdentifier::Owned,
                        requested_quota: plan_params.capacity_quota(),
                        max_admitted_quota: scope.max_capacity_quota(),
                    },
                    None,
                ));
            }
            SeedHostOutputForm::try_new(SeedHostOutputFormConstructorParams {
                operation,
                emitted_root_form: None,
                emitted_locator_form: None,
                emitted_audit_packet_form: None,
                emitted_deployment_id_form: None,
                effective_holding_kind: plan_params.holding_kind(),
                effective_finality: plan_params.requested_finality(),
                provisional_on_return: plan_params.requested_finality()
                    == Some(SeedHostFinalityMode::Compensable),
                inherited_slots: BTreeSet::new(),
            })
            .map_err(|e| {
                boundary_value_refusal(operation, None, SeedHostBoundaryError::Declaration(e), None)
            })
        }
        Err(refusal) => Err(map_composition_refusal(
            invoke_span,
            plan_params,
            refusal,
            None,
        )),
    }
}

pub(super) fn holding_conflict_error(
    operation: SeedHostOperationKind,
    detail: SeedHostHoldingConflictDetail,
    ticket: Option<SeedHostSingleUseTicket>,
) -> SeedHostError {
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(operation),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::HoldingStateConflict(Box::new(detail)),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: ticket,
            },
        },
    })
}

pub(super) fn role_metadata_for(
    object_role: SeedHostObjectRole,
    baseline: Option<&OwnedHoldingBaseline>,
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

pub(super) fn select_evictable_voluntary_lru(
    state: &OwnedCoordinationState,
    plan_params: SeedHostPlanParams,
    additional_bytes: u64,
    exclude_key: Option<HoldingMapKey>,
) -> Option<Vec<HoldingMapKey>> {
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
    invoke_span: &Span,
    state: &OwnedCoordinationState,
    plan_params: SeedHostPlanParams,
    action: &OwnedPendingStageAction,
    ticket: Option<SeedHostSingleUseTicket>,
) -> Result<(), SeedHostError> {
    let operation = plan_params.operation();
    match action {
        OwnedPendingStageAction::PinCustody(spec) => {
            let key = (spec.object_role, spec.root);
            if let Some(existing) = state.holdings.get(&key) {
                if existing.active.total_byte_length != spec.total_byte_length {
                    return Err(holding_conflict_error(
                        operation,
                        SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                            role_metadata: role_metadata_for(
                                spec.object_role,
                                Some(&existing.active),
                            ),
                            target_root: spec.root,
                            deployment_id: existing.active.deployment_id.clone(),
                            expected_locator_shape: None,
                            conflict_state:
                                SeedHostHoldingConflictState::ImmutableMetadataMismatch {
                                    current_custody_state: Some(existing.active.custody_state),
                                    current_holding_kind: Some(existing.active.holding_kind),
                                },
                        }),
                        ticket,
                    ));
                }
                return Ok(());
            }
            if select_evictable_voluntary_lru(state, plan_params, spec.total_byte_length, Some(key))
                .is_none()
            {
                emit_quota_or_eviction_event(
                    invoke_span,
                    OwnedSeedHostSettingsField::CapacityQuota,
                    0,
                );
                emit_quota_or_eviction_event(
                    invoke_span,
                    OwnedSeedHostSettingsField::EvictionPolicy,
                    0,
                );
                return Err(SeedHostError::new(SeedHostErrorParams {
                    operation: Some(operation),
                    cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                        member_id: Some(SeedHostIdentifier::Owned),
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
            Ok(())
        }
        OwnedPendingStageAction::Settlement(spec) => {
            let key = (spec.object_role, spec.root);
            let Some(existing) = state.holdings.get(&key) else {
                return Err(holding_conflict_error(
                    operation,
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, None),
                        target_root: spec.root,
                        deployment_id: None,
                        expected_locator_shape: None,
                        conflict_state: SeedHostHoldingConflictState::HoldingNotFound,
                    }),
                    ticket,
                ));
            };
            let is_provisional = existing.active.custody_state == SeedHostCustodyState::Provisional
                || existing.pending_provisional_eviction
                || existing.pre_provisional_snapshot.is_some();
            if !is_provisional {
                return Err(holding_conflict_error(
                    operation,
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, Some(&existing.active)),
                        target_root: spec.root,
                        deployment_id: existing.active.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state:
                            SeedHostHoldingConflictState::InvalidCustodyStateTransition {
                                current_custody_state: Some(existing.active.custody_state),
                                current_holding_kind: Some(existing.active.holding_kind),
                            },
                    }),
                    ticket,
                ));
            }
            Ok(())
        }
        OwnedPendingStageAction::UpdateHoldingPolicy(spec) => {
            let key = (spec.object_role, spec.root);
            let Some(existing) = state.holdings.get(&key) else {
                return Err(holding_conflict_error(
                    operation,
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, None),
                        target_root: spec.root,
                        deployment_id: None,
                        expected_locator_shape: None,
                        conflict_state: SeedHostHoldingConflictState::HoldingNotFound,
                    }),
                    ticket,
                ));
            };
            if existing.active.holding_kind == SeedHostHoldingKind::Obligated
                && spec.holding_kind == SeedHostHoldingKind::Voluntary
            {
                return Err(holding_conflict_error(
                    operation,
                    SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                        role_metadata: role_metadata_for(spec.object_role, Some(&existing.active)),
                        target_root: spec.root,
                        deployment_id: existing.active.deployment_id.clone(),
                        expected_locator_shape: None,
                        conflict_state:
                            SeedHostHoldingConflictState::ObligatedHoldingDowngradeForbidden {
                                current_custody_state: Some(existing.active.custody_state),
                            },
                    }),
                    ticket,
                ));
            }
            Ok(())
        }
        OwnedPendingStageAction::EvictVoluntary(spec) => {
            for &key in &spec.explicit_targets {
                let Some(existing) = state.holdings.get(&key) else {
                    return Err(holding_conflict_error(
                        operation,
                        SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                            role_metadata: role_metadata_for(key.0, None),
                            target_root: key.1,
                            deployment_id: None,
                            expected_locator_shape: None,
                            conflict_state: SeedHostHoldingConflictState::HoldingNotFound,
                        }),
                        ticket,
                    ));
                };
                if !existing.active.holding_kind.admits_eviction() {
                    emit_quota_or_eviction_event(
                        invoke_span,
                        OwnedSeedHostSettingsField::EvictionPolicy,
                        0,
                    );
                    return Err(holding_conflict_error(
                        operation,
                        SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
                            role_metadata: role_metadata_for(key.0, Some(&existing.active)),
                            target_root: key.1,
                            deployment_id: existing.active.deployment_id.clone(),
                            expected_locator_shape: None,
                            conflict_state:
                                SeedHostHoldingConflictState::ObligatedHoldingNonEvictable {
                                    current_custody_state: Some(existing.active.custody_state),
                                },
                        }),
                        ticket,
                    ));
                }
            }
            Ok(())
        }
    }
}
