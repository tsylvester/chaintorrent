//! Committed and provisional `UpdateHoldingPolicy` and `EvictVoluntary` mutation handlers for [`super`].

use crate::declaration::{
    MAX_EVICTED_ROOTS_PER_CALL, SeedHostCustodyState, SeedHostFinalityMode, SeedHostOperationKind,
    SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputPayload,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostHoldingConflictDetail,
    SeedHostHoldingConflictDetailParams, SeedHostHoldingConflictState, SeedHostInfallibleCause,
    SeedHostPostOrInFlightDisposition,
};

use super::interface_substitute::{
    HoldingMapKey, PendingEvictVoluntarySpec, PendingUpdatePolicySpec, StoredHoldingEntry,
    SubstituteCustodyState,
};
use super::invoke_admissibility::{
    holding_conflict_error, merge_distinct_locators, role_metadata_for,
};
use super::invoke_crypto::{encode_root_product, synthesize_emitted_locator};
use super::invoke_mutations::{
    CommitMutationParams, audit_status_for_member, build_capacity_snapshot,
    materialize_holding_record, next_lru_sequence, recompute_capacity_totals,
    verified_state_for_directive,
};

pub(super) fn apply_update_policy(
    ctx: &CommitMutationParams<'_>,
    state: &mut SubstituteCustodyState,
    spec: &PendingUpdatePolicySpec,
) -> Result<SeedHostOutput, SeedHostError> {
    let declaration = ctx.declaration;
    let digest_secret = ctx.digest_secret;
    let plan_params = ctx.plan_params;
    let expected_output_form = ctx.expected_output_form;
    let ticket_deployment_id = ctx.ticket_deployment_id.clone();
    let commit_receipt = ctx.commit_receipt;
    let key = (spec.object_role, spec.root);
    let is_compensable =
        plan_params.requested_finality() == Some(SeedHostFinalityMode::Compensable);

    let Some(prior_entry) = state.holdings.get(&key).cloned() else {
        let detail = SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
            role_metadata: role_metadata_for(spec.object_role, None),
            target_root: spec.root,
            deployment_id: None,
            expected_locator_shape: None,
            conflict_state: SeedHostHoldingConflictState::HoldingNotFound,
        });
        return Err(holding_conflict_error(
            declaration,
            SeedHostOperationKind::UpdateHoldingPolicy,
            detail,
            None,
        ));
    };
    let next_lru = next_lru_sequence(
        declaration,
        SeedHostOperationKind::UpdateHoldingPolicy,
        state,
    )?;

    let mut updated = prior_entry.active.clone();
    updated.holding_kind = updated.holding_kind.merge_retention(spec.holding_kind);
    updated.seeding_directive = spec.seeding_directive;
    updated.deployment_id = updated
        .deployment_id
        .or_else(|| spec.deployment_id.clone())
        .or(ticket_deployment_id);
    if updated.parameter_set_digest.is_none() {
        updated.parameter_set_digest = spec.parameter_set_digest.clone();
    }
    if updated.piece_geometry.is_none() {
        updated.piece_geometry = spec.piece_geometry.clone();
    }
    updated.locators =
        merge_distinct_locators(&updated.locators, &spec.locators).unwrap_or(updated.locators);
    if updated.locators.is_empty()
        && let Some(loc_form) = expected_output_form.emitted_locator_form()
        && let Ok(synth) = synthesize_emitted_locator(
            digest_secret,
            loc_form,
            spec.object_role,
            spec.root,
            updated.deployment_id.as_ref(),
            updated.parameter_set_digest.as_ref(),
        )
    {
        updated.locators.push(synth);
    }
    updated.lru_sequence = next_lru;
    if is_compensable {
        updated.custody_state = SeedHostCustodyState::Provisional;
        updated.audit_status = None;
    } else {
        updated.custody_state = verified_state_for_directive(updated.seeding_directive);
        updated.audit_status = Some(audit_status_for_member(declaration));
    }

    let committed_baseline = if is_compensable {
        prior_entry.committed_baseline.or_else(|| {
            if prior_entry.active.custody_state.is_visible_in_archive() {
                Some(prior_entry.active)
            } else {
                None
            }
        })
    } else {
        None
    };

    state.holdings.insert(
        key,
        StoredHoldingEntry {
            active: updated.clone(),
            committed_baseline,
            pending_provisional_eviction: false,
        },
    );
    recompute_capacity_totals(state);

    let holding = materialize_holding_record(
        digest_secret,
        &updated,
        plan_params,
        Some(expected_output_form),
    )
    .map_err(|b| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(declaration.member_id()),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(b),
                },
                custody: SeedHostDispositionCustody::PostOrInFlight {
                    disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                },
            },
        })
    })?;
    let snapshot = build_capacity_snapshot(state, plan_params);
    SeedHostOutput::try_new(SeedHostOutputConstructorParams {
        payload: SeedHostOutputPayload::HoldingPolicyUpdated {
            holding,
            commit_receipt,
        },
        capacity_snapshot: snapshot,
    })
    .map_err(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(declaration.member_id()),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(SeedHostBoundaryError::Declaration(e)),
                },
                custody: SeedHostDispositionCustody::PostOrInFlight {
                    disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                },
            },
        })
    })
}

pub(super) fn apply_evict_voluntary(
    ctx: &CommitMutationParams<'_>,
    state: &mut SubstituteCustodyState,
    spec: &PendingEvictVoluntarySpec,
) -> Result<SeedHostOutput, SeedHostError> {
    let declaration = ctx.declaration;
    let plan_params = ctx.plan_params;
    let commit_receipt = ctx.commit_receipt;
    let is_compensable =
        plan_params.requested_finality() == Some(SeedHostFinalityMode::Compensable);
    let scope = declaration.authority_scope();

    let mut targets: Vec<(u64, HoldingMapKey, u64)> = match spec.target_key {
        Some(key) => state
            .holdings
            .get(&key)
            .filter(|e| {
                e.active.holding_kind.admits_eviction()
                    && e.active.custody_state.is_visible_in_archive()
                    && !e.pending_provisional_eviction
            })
            .map(|e| vec![(e.active.lru_sequence, key, e.active.total_byte_length)])
            .unwrap_or_default(),
        None => {
            let mut list: Vec<(u64, HoldingMapKey, u64)> = state
                .holdings
                .iter()
                .filter(|&(&(role, root), e)| {
                    scope.admitted_object_roles().contains(&role)
                        && scope
                            .admitted_commitment_schemes()
                            .contains(&root.scheme_id())
                        && plan_params.object_role().is_none_or(|r| r == role)
                        && root.scheme_id() == plan_params.commitment_scheme_id()
                        && e.active.holding_kind.admits_eviction()
                        && e.active.custody_state.is_visible_in_archive()
                        && !e.pending_provisional_eviction
                })
                .map(|(key, e)| (e.active.lru_sequence, *key, e.active.total_byte_length))
                .collect();
            list.sort_by_key(|&(seq, key, _)| (seq, key));
            list
        }
    };

    if targets.len() > MAX_EVICTED_ROOTS_PER_CALL {
        tracing::info!(
            setting = "declaration.max_evicted_roots_per_call",
            max_evicted_roots_per_call = MAX_EVICTED_ROOTS_PER_CALL,
            eligible_voluntary_count = targets.len(),
            "bounding voluntary eviction batch to declaration ceiling"
        );
        targets.truncate(MAX_EVICTED_ROOTS_PER_CALL);
    }

    let mut evicted_voluntary_roots = Vec::with_capacity(targets.len());
    let mut reclaimed_bytes = 0_u64;
    for (_, key, bytes) in targets {
        if let Ok(encoded_root) = encode_root_product(
            key.0,
            key.1.scheme_id(),
            plan_params.merkle_codec_kind(),
            key.1,
        ) {
            evicted_voluntary_roots.push(encoded_root);
            if is_compensable {
                if let Some(entry) = state.holdings.get_mut(&key) {
                    entry.pending_provisional_eviction = true;
                }
            } else {
                let _ = state.holdings.remove(&key);
                reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
            }
        }
    }
    recompute_capacity_totals(state);

    let snapshot = build_capacity_snapshot(state, plan_params);
    SeedHostOutput::try_new(SeedHostOutputConstructorParams {
        payload: SeedHostOutputPayload::VoluntaryEvicted {
            evicted_voluntary_roots,
            reclaimed_bytes,
            commit_receipt,
        },
        capacity_snapshot: snapshot,
    })
    .map_err(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::EvictVoluntary),
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(declaration.member_id()),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(SeedHostBoundaryError::Declaration(e)),
                },
                custody: SeedHostDispositionCustody::PostOrInFlight {
                    disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                },
            },
        })
    })
}
