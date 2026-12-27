//! Mutating custody execution (`PinCustody`, `FinalizeCustody`, `CompensateCustody`,
//! `UpdateHoldingPolicy`, `EvictVoluntary`) over in-memory archive state for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt,
};
use protocol_products::swarm_locators::SwarmLocatorProduct;
use seed_host_port::declaration::{
    MAX_EVICTED_ROOTS_PER_CALL, MAX_OBJECT_SWARM_LOCATORS, ObjectSeedingDirective,
    SeedHostCustodyAuditStatus, SeedHostCustodyState, SeedHostFinalityMode, SeedHostInputSlot,
    SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputForm, SeedHostOutputPayload,
    SeedHostPlanParams, SeedHostSingleUseTicket,
};
use seed_host_port::error::{SeedHostBoundaryError, SeedHostError};
use tracing::Span;

use crate::settings::OwnedSeedHostSettingsField;

use super::interface::{
    HoldingMapKey, OwnedHoldingBaseline, OwnedHoldingEntry, OwnedPendingStageAction,
    OwnedSeedHostAdapter,
};
use super::invoke_admissibility::{
    boundary_value_refusal, encode_root_product, select_evictable_voluntary_lru,
};
pub(super) use super::invoke_persist::{build_capacity_snapshot, recompute_capacity_totals};
use super::telemetry::emit_quota_or_eviction_event;

fn verified_state_for_directive(directive: ObjectSeedingDirective) -> SeedHostCustodyState {
    match directive {
        ObjectSeedingDirective::Seed => SeedHostCustodyState::VerifiedSeeding,
        ObjectSeedingDirective::DoNotSeed => SeedHostCustodyState::VerifiedPaused,
    }
}

fn merge_distinct_locators(
    existing: &[SwarmLocatorProduct],
    incoming: &[SwarmLocatorProduct],
) -> Vec<SwarmLocatorProduct> {
    let mut merged = existing.to_vec();
    for loc in incoming {
        if !merged.contains(loc) && merged.len() < MAX_OBJECT_SWARM_LOCATORS {
            merged.push(loc.clone());
        }
    }
    merged
}

impl OwnedSeedHostAdapter {
    pub(super) fn apply_mutating_action_in_memory(
        &self,
        invoke_span: &Span,
        plan_params: SeedHostPlanParams,
        expected_output_form: Option<&SeedHostOutputForm>,
        action: &OwnedPendingStageAction,
        ticket: Option<SeedHostSingleUseTicket>,
        _stage_key: StageIdempotencyKey,
    ) -> Result<(SeedHostOutput, Option<OwnedHoldingBaseline>), SeedHostError> {
        let operation = plan_params.operation();
        let (commit_receipt, ticket_deployment_id): (
            Option<SingleUseCommitReceipt>,
            Option<protocol_products::deployment_identity::DeploymentId>,
        ) = match ticket {
            Some(t) => {
                let committed = t
                    .commit_for_custody_or_emission(SingleUseCommitParams {
                        mode: SingleUseCommitMode::DurableStoreCustody,
                    })
                    .map_err(|err| {
                        let reason = err.reason().clone();
                        let recovered = err.into_unconsumed();
                        boundary_value_refusal(
                            operation,
                            Some(SeedHostInputSlot::SingleUseTicket),
                            SeedHostBoundaryError::Declaration(reason),
                            Some(recovered),
                        )
                    })?;
                (
                    Some(committed.commit_receipt),
                    committed.emitted_deployment_id,
                )
            }
            None => (None, None),
        };

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let (payload, persisted_baseline) = match action {
            OwnedPendingStageAction::PinCustody(spec) => {
                let key = (spec.object_role, spec.root);
                let mut evicted_roots = Vec::new();
                if !guard.holdings.contains_key(&key)
                    && let Some(evict_keys) = select_evictable_voluntary_lru(
                        &guard,
                        plan_params,
                        spec.total_byte_length,
                        Some(key),
                    )
                {
                    if !evict_keys.is_empty() {
                        emit_quota_or_eviction_event(
                            invoke_span,
                            OwnedSeedHostSettingsField::EvictionPolicy,
                            evict_keys.len(),
                        );
                    }
                    for ek in evict_keys {
                        if let Some(removed) = guard.holdings.remove(&ek)
                            && let Ok(rp) = encode_root_product(
                                removed.active.object_role,
                                removed.active.root.scheme_id(),
                                plan_params.merkle_codec_kind(),
                                removed.active.root,
                            )
                        {
                            evicted_roots.push(rp);
                        }
                    }
                }
                guard.lru_sequence = guard.lru_sequence.saturating_add(1_u64);
                let lru_seq = guard.lru_sequence;
                let next_state = match spec.finality {
                    SeedHostFinalityMode::Compensable => SeedHostCustodyState::Provisional,
                    SeedHostFinalityMode::Resumable => {
                        verified_state_for_directive(spec.seeding_directive)
                    }
                };
                let next_audit_status = match next_state {
                    SeedHostCustodyState::VerifiedSeeding
                    | SeedHostCustodyState::VerifiedPaused => {
                        Some(SeedHostCustodyAuditStatus::LocalOutboard)
                    }
                    SeedHostCustodyState::Provisional | SeedHostCustodyState::ResumingTransfer => {
                        None
                    }
                };
                let entry = match guard.holdings.get(&key).cloned() {
                    Some(existing) => {
                        let mut updated = existing.active.clone();
                        updated.holding_kind = existing
                            .active
                            .holding_kind
                            .merge_retention(spec.holding_kind);
                        updated.custody_state = next_state;
                        updated.seeding_directive = spec.seeding_directive;
                        updated.locators =
                            merge_distinct_locators(&existing.active.locators, &spec.locators);
                        updated.audit_status = next_audit_status;
                        updated.lru_sequence = lru_seq;
                        if updated.deployment_id.is_none() {
                            updated.deployment_id =
                                spec.deployment_id.clone().or(ticket_deployment_id);
                        }
                        if spec.outboard.is_some() {
                            updated.outboard = spec.outboard.clone();
                        }
                        if !spec.verified_slices.is_empty() {
                            updated.verified_slices = spec.verified_slices.clone();
                        }
                        OwnedHoldingEntry {
                            pre_provisional_snapshot: if spec.finality
                                == SeedHostFinalityMode::Compensable
                            {
                                Some(existing.active)
                            } else {
                                None
                            },
                            active: updated,
                            pending_provisional_eviction: false,
                        }
                    }
                    None => OwnedHoldingEntry {
                        active: OwnedHoldingBaseline {
                            object_role: spec.object_role,
                            root: spec.root,
                            scheme_id: spec.scheme_id,
                            deployment_id: spec.deployment_id.clone().or(ticket_deployment_id),
                            parameter_set_digest: spec.parameter_set_digest.clone(),
                            piece_geometry: spec.piece_geometry.clone(),
                            total_byte_length: spec.total_byte_length,
                            holding_kind: spec.holding_kind,
                            custody_state: next_state,
                            seeding_directive: spec.seeding_directive,
                            audit_status: next_audit_status,
                            locators: spec.locators.clone(),
                            outboard: spec.outboard.clone(),
                            verified_slices: spec.verified_slices.clone(),
                            lru_sequence: lru_seq,
                        },
                        pre_provisional_snapshot: None,
                        pending_provisional_eviction: false,
                    },
                };
                let baseline_clone = entry.active.clone();
                guard.holdings.insert(key, entry);
                recompute_capacity_totals(&mut guard);
                let record = self
                    .materialize_holding_record(&baseline_clone, plan_params, expected_output_form)
                    .map_err(|e| boundary_value_refusal(operation, None, e, None))?;
                let _ = evicted_roots;
                (
                    SeedHostOutputPayload::CustodyPinned {
                        holding: record,
                        commit_receipt,
                    },
                    Some(baseline_clone),
                )
            }
            OwnedPendingStageAction::Settlement(spec) => {
                let key = (spec.object_role, spec.root);
                if spec.is_finalize {
                    let Some(mut entry) = guard.holdings.remove(&key) else {
                        return Err(boundary_value_refusal(
                            operation,
                            None,
                            SeedHostBoundaryError::Declaration(
                                seed_host_port::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
                            ),
                            None,
                        ));
                    };
                    if entry.pending_provisional_eviction {
                        recompute_capacity_totals(&mut guard);
                        let record = self
                            .materialize_holding_record(
                                &entry.active,
                                plan_params,
                                expected_output_form,
                            )
                            .map_err(|e| boundary_value_refusal(operation, None, e, None))?;
                        (
                            SeedHostOutputPayload::CustodyFinalized { holding: record },
                            None,
                        )
                    } else {
                        entry.active.custody_state =
                            verified_state_for_directive(entry.active.seeding_directive);
                        entry.active.audit_status = Some(SeedHostCustodyAuditStatus::LocalOutboard);
                        entry.pre_provisional_snapshot = None;
                        let baseline_clone = entry.active.clone();
                        guard.holdings.insert(key, entry);
                        recompute_capacity_totals(&mut guard);
                        let record = self
                            .materialize_holding_record(
                                &baseline_clone,
                                plan_params,
                                expected_output_form,
                            )
                            .map_err(|e| boundary_value_refusal(operation, None, e, None))?;
                        (
                            SeedHostOutputPayload::CustodyFinalized { holding: record },
                            Some(baseline_clone),
                        )
                    }
                } else {
                    let removed = guard.holdings.remove(&key);
                    let mut restored = None;
                    let mut reclaimed_bytes = 0_u64;
                    if let Some(entry) = removed {
                        if let Some(prev) = entry.pre_provisional_snapshot {
                            restored = Some(prev.clone());
                            guard.holdings.insert(
                                key,
                                OwnedHoldingEntry {
                                    active: prev,
                                    pre_provisional_snapshot: None,
                                    pending_provisional_eviction: false,
                                },
                            );
                        } else {
                            reclaimed_bytes = entry.active.total_byte_length;
                        }
                    }
                    recompute_capacity_totals(&mut guard);
                    let root_prod = encode_root_product(
                        spec.object_role,
                        plan_params.commitment_scheme_id(),
                        plan_params.merkle_codec_kind(),
                        spec.root,
                    )
                    .map_err(|e| boundary_value_refusal(operation, None, e, None))?;
                    (
                        SeedHostOutputPayload::CustodyCompensated {
                            object_role: spec.object_role,
                            compensated_root: root_prod,
                            reclaimed_bytes,
                        },
                        restored,
                    )
                }
            }
            OwnedPendingStageAction::UpdateHoldingPolicy(spec) => {
                let key = (spec.object_role, spec.root);
                let Some(existing) = guard.holdings.get(&key).cloned() else {
                    return Err(boundary_value_refusal(
                        operation,
                        None,
                        SeedHostBoundaryError::Declaration(
                            seed_host_port::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
                        ),
                        None,
                    ));
                };
                let mut updated = existing.active.clone();
                updated.holding_kind = existing
                    .active
                    .holding_kind
                    .merge_retention(spec.holding_kind);
                updated.seeding_directive = spec.seeding_directive;
                updated.custody_state = match spec.finality {
                    SeedHostFinalityMode::Compensable => SeedHostCustodyState::Provisional,
                    SeedHostFinalityMode::Resumable => {
                        verified_state_for_directive(spec.seeding_directive)
                    }
                };
                updated.audit_status = match updated.custody_state {
                    SeedHostCustodyState::VerifiedSeeding
                    | SeedHostCustodyState::VerifiedPaused => {
                        Some(SeedHostCustodyAuditStatus::LocalOutboard)
                    }
                    SeedHostCustodyState::Provisional | SeedHostCustodyState::ResumingTransfer => {
                        None
                    }
                };
                updated.locators =
                    merge_distinct_locators(&existing.active.locators, &spec.additional_locators);
                let baseline_clone = updated.clone();
                guard.holdings.insert(
                    key,
                    OwnedHoldingEntry {
                        active: updated,
                        pre_provisional_snapshot: if spec.finality
                            == SeedHostFinalityMode::Compensable
                        {
                            Some(existing.active)
                        } else {
                            None
                        },
                        pending_provisional_eviction: false,
                    },
                );
                recompute_capacity_totals(&mut guard);
                let record = self
                    .materialize_holding_record(&baseline_clone, plan_params, expected_output_form)
                    .map_err(|e| boundary_value_refusal(operation, None, e, None))?;
                (
                    SeedHostOutputPayload::HoldingPolicyUpdated {
                        holding: record,
                        commit_receipt,
                    },
                    Some(baseline_clone),
                )
            }
            OwnedPendingStageAction::EvictVoluntary(spec) => {
                let mut targets: Vec<HoldingMapKey> = Vec::new();
                if !spec.explicit_targets.is_empty() {
                    for &k in &spec.explicit_targets {
                        if targets.len() >= MAX_EVICTED_ROOTS_PER_CALL {
                            break;
                        }
                        if !targets.contains(&k) {
                            targets.push(k);
                        }
                    }
                } else {
                    let mut candidates: Vec<(u64, HoldingMapKey, u64)> = guard
                        .holdings
                        .iter()
                        .filter(|(_, e)| {
                            e.active.holding_kind.admits_eviction()
                                && e.active.custody_state != SeedHostCustodyState::Provisional
                                && !e.pending_provisional_eviction
                        })
                        .map(|(&k, e)| (e.active.lru_sequence, k, e.active.total_byte_length))
                        .collect();
                    candidates.sort_by_key(|&(seq, k, _)| (seq, k));
                    let mut reclaimed = 0_u64;
                    for (_, k, bytes) in candidates {
                        if targets.len() >= MAX_EVICTED_ROOTS_PER_CALL {
                            break;
                        }
                        targets.push(k);
                        reclaimed = reclaimed.saturating_add(bytes);
                        if let Some(goal) = spec.target_reclaim_bytes
                            && reclaimed >= goal
                        {
                            break;
                        }
                    }
                }
                let mut evicted_roots = Vec::new();
                let mut reclaimed_bytes = 0_u64;
                for k in targets {
                    if spec.finality == SeedHostFinalityMode::Compensable {
                        if let Some(entry) = guard.holdings.get_mut(&k) {
                            entry.pre_provisional_snapshot = Some(entry.active.clone());
                            entry.pending_provisional_eviction = true;
                            reclaimed_bytes =
                                reclaimed_bytes.saturating_add(entry.active.total_byte_length);
                            if let Ok(rp) = encode_root_product(
                                entry.active.object_role,
                                entry.active.root.scheme_id(),
                                plan_params.merkle_codec_kind(),
                                entry.active.root,
                            ) {
                                evicted_roots.push(rp);
                            }
                        }
                    } else if let Some(removed) = guard.holdings.remove(&k) {
                        reclaimed_bytes =
                            reclaimed_bytes.saturating_add(removed.active.total_byte_length);
                        if let Ok(rp) = encode_root_product(
                            removed.active.object_role,
                            removed.active.root.scheme_id(),
                            plan_params.merkle_codec_kind(),
                            removed.active.root,
                        ) {
                            evicted_roots.push(rp);
                        }
                    }
                }
                recompute_capacity_totals(&mut guard);
                (
                    SeedHostOutputPayload::VoluntaryEvicted {
                        evicted_voluntary_roots: evicted_roots,
                        reclaimed_bytes,
                        commit_receipt,
                    },
                    None,
                )
            }
        };

        let capacity_snapshot = build_capacity_snapshot(&guard, plan_params)
            .map_err(|e| boundary_value_refusal(operation, None, e, None))?;
        drop(guard);
        let output = SeedHostOutput::try_new(SeedHostOutputConstructorParams {
            payload,
            capacity_snapshot,
        })
        .map_err(|e| {
            boundary_value_refusal(operation, None, SeedHostBoundaryError::Declaration(e), None)
        })?;
        Ok((output, persisted_baseline))
    }
}
