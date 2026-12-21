//! Committed and provisional state mutations for `PinCustody`, `FinalizeCustody`, and `CompensateCustody` plus shared capacity/record helpers for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use crate::declaration::{
    ObjectSeedingDirective, SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams,
    SeedHostCustodyAuditStatus, SeedHostCustodyState, SeedHostDeclaration, SeedHostFinalityMode,
    SeedHostHoldingKind, SeedHostHoldingRecord, SeedHostHoldingRecordConstructorParams,
    SeedHostOperationKind, SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputForm,
    SeedHostOutputPayload, SeedHostPlanParams,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostHoldingConflictDetail,
    SeedHostHoldingConflictDetailParams, SeedHostHoldingConflictState, SeedHostInfallibleCause,
    SeedHostPostOrInFlightDisposition, SeedHostRecoverableValueRefusal,
};

use super::interface::SeedHostSubstituteMemberError;
use super::interface_substitute::{
    PendingPinSpec, PendingSettlementSpec, PendingStageAction, StoredHoldingBaseline,
    StoredHoldingEntry, SubstituteCustodyState,
};
use super::invoke_admissibility::{
    holding_conflict_error, merge_distinct_locators, role_metadata_for,
    select_evictable_voluntary_lru_prefix,
};
use super::invoke_crypto::{encode_root_product, synthesize_emitted_locator};
use super::invoke_mutations_policy::{apply_evict_voluntary, apply_update_policy};

pub(super) fn audit_status_for_member(
    declaration: &SeedHostDeclaration,
) -> SeedHostCustodyAuditStatus {
    if declaration.member_id().is_delegated() {
        SeedHostCustodyAuditStatus::DelegatedChallenge
    } else {
        SeedHostCustodyAuditStatus::LocalOutboard
    }
}

pub(super) fn verified_state_for_directive(
    directive: ObjectSeedingDirective,
) -> SeedHostCustodyState {
    match directive {
        ObjectSeedingDirective::Seed => SeedHostCustodyState::VerifiedSeeding,
        ObjectSeedingDirective::DoNotSeed => SeedHostCustodyState::VerifiedPaused,
    }
}

pub(super) fn recompute_capacity_totals(state: &mut SubstituteCustodyState) {
    let mut obligated_bytes = 0_u64;
    let mut voluntary_bytes = 0_u64;
    let mut obligated_count = 0_u64;
    let mut voluntary_count = 0_u64;
    for entry in state.holdings.values() {
        match entry.active.holding_kind {
            SeedHostHoldingKind::Obligated => {
                obligated_bytes = obligated_bytes.saturating_add(entry.active.total_byte_length);
                obligated_count = obligated_count.saturating_add(1_u64);
            }
            SeedHostHoldingKind::Voluntary => {
                voluntary_bytes = voluntary_bytes.saturating_add(entry.active.total_byte_length);
                voluntary_count = voluntary_count.saturating_add(1_u64);
            }
        }
    }
    state.obligated_bytes = obligated_bytes;
    state.voluntary_bytes = voluntary_bytes;
    state.obligated_object_count = obligated_count;
    state.voluntary_object_count = voluntary_count;
}

pub(super) fn build_capacity_snapshot(
    state: &SubstituteCustodyState,
    plan_params: SeedHostPlanParams,
) -> SeedHostCapacitySnapshot {
    let total_held_bytes = state.obligated_bytes.saturating_add(state.voluntary_bytes);
    SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
        capacity_quota: plan_params.capacity_quota(),
        eviction_policy: plan_params.eviction_policy(),
        voluntary_policy: plan_params.voluntary_policy(),
        obligated_bytes: state.obligated_bytes,
        voluntary_bytes: state.voluntary_bytes,
        total_held_bytes,
        obligated_object_count: state.obligated_object_count,
        voluntary_object_count: state.voluntary_object_count,
    })
    .unwrap_or_else(|_| crate::declaration::build_seed_host_capacity_snapshot(Default::default()))
}

pub(super) fn materialize_holding_record(
    digest_secret: &SecretWrapper,
    baseline: &StoredHoldingBaseline,
    plan_params: SeedHostPlanParams,
    expected_output_form: Option<&SeedHostOutputForm>,
) -> Result<SeedHostHoldingRecord, SeedHostBoundaryError> {
    let object_root = encode_root_product(
        baseline.object_role,
        baseline.root.scheme_id(),
        plan_params.merkle_codec_kind(),
        baseline.root,
    )?;
    let locators = if let Some(expected_loc_form) =
        expected_output_form.and_then(SeedHostOutputForm::emitted_locator_form)
    {
        let mut aligned: Vec<SwarmLocatorProduct> = baseline
            .locators
            .iter()
            .filter(|loc| loc.form() == expected_loc_form)
            .cloned()
            .collect();
        if aligned.is_empty() {
            aligned.push(synthesize_emitted_locator(
                digest_secret,
                expected_loc_form,
                baseline.object_role,
                baseline.root,
                baseline.deployment_id.as_ref(),
                baseline.parameter_set_digest.as_ref(),
            )?);
        }
        aligned
    } else {
        baseline.locators.clone()
    };

    SeedHostHoldingRecord::try_new(SeedHostHoldingRecordConstructorParams {
        object_role: baseline.object_role,
        object_root,
        deployment_id: baseline.deployment_id.clone(),
        parameter_set_digest: baseline.parameter_set_digest.clone(),
        piece_geometry: baseline.piece_geometry.clone(),
        total_byte_length: baseline.total_byte_length,
        holding_kind: baseline.holding_kind,
        seeding_directive: baseline.seeding_directive,
        custody_state: baseline.custody_state,
        audit_status: baseline.audit_status,
        locators,
    })
    .map_err(SeedHostBoundaryError::Declaration)
}

pub(super) struct CommitMutationParams<'a> {
    pub(super) declaration: &'a SeedHostDeclaration,
    pub(super) digest_secret: &'a SecretWrapper,
    pub(super) plan_params: SeedHostPlanParams,
    pub(super) expected_output_form: &'a SeedHostOutputForm,
    pub(super) ticket_deployment_id: Option<DeploymentId>,
    pub(super) commit_receipt: Option<SingleUseCommitReceipt>,
}

pub(super) fn apply_committed_mutation(
    ctx: &CommitMutationParams<'_>,
    state: &mut SubstituteCustodyState,
    action: &PendingStageAction,
) -> Result<SeedHostOutput, SeedHostError> {
    let member_id = ctx.declaration.member_id();
    let operation = ctx.plan_params.operation();

    match action {
        PendingStageAction::PinCustody(spec) => apply_pin_custody(ctx, state, spec),
        PendingStageAction::FinalizeCustody(spec) => apply_finalize_custody(ctx, state, spec),
        PendingStageAction::CompensateCustody(spec) => apply_compensate_custody(ctx, state, spec),
        PendingStageAction::UpdateHoldingPolicy(spec) => apply_update_policy(ctx, state, spec),
        PendingStageAction::EvictVoluntary(spec) => apply_evict_voluntary(ctx, state, spec),
    }
    .map_err(|err| {
        if err.operation().is_some() {
            err
        } else {
            SeedHostError::new(SeedHostErrorParams {
                operation: Some(operation),
                cause: SeedHostInfallibleCause::from_member_source(
                    member_id,
                    SeedHostSubstituteMemberError::ServicePolicyRejected { operation },
                    SeedHostDispositionCustody::PostOrInFlight {
                        disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                    },
                ),
            })
        }
    })
}

pub(super) fn next_lru_sequence(
    declaration: &SeedHostDeclaration,
    operation: SeedHostOperationKind,
    state: &mut SubstituteCustodyState,
) -> Result<u64, SeedHostError> {
    let Some(next) = state.lru_sequence.checked_add(1_u64) else {
        return Err(SeedHostError::new(SeedHostErrorParams {
            operation: Some(operation),
            cause: SeedHostInfallibleCause::from_member_source(
                declaration.member_id(),
                SeedHostSubstituteMemberError::LruSequenceExhausted {
                    last_sequence: state.lru_sequence,
                },
                SeedHostDispositionCustody::PostOrInFlight {
                    disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
                },
            ),
        }));
    };
    state.lru_sequence = next;
    Ok(next)
}

fn apply_pin_custody(
    ctx: &CommitMutationParams<'_>,
    state: &mut SubstituteCustodyState,
    spec: &PendingPinSpec,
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

    let to_evict = if state.holdings.contains_key(&key) {
        Vec::new()
    } else {
        select_evictable_voluntary_lru_prefix(state, plan_params, spec.total_byte_length, Some(key))
            .ok_or_else(|| {
                SeedHostError::new(SeedHostErrorParams {
                    operation: Some(SeedHostOperationKind::PinCustody),
                    cause: SeedHostInfallibleCause::RecoverableValueRefusal {
                        member_id: Some(declaration.member_id()),
                        refusal: SeedHostRecoverableValueRefusal::CapacityQuotaExceeded {
                            quota: plan_params.capacity_quota(),
                            obligated_bytes: state.obligated_bytes,
                            voluntary_bytes: state.voluntary_bytes,
                            requested_additional_bytes: spec.total_byte_length,
                        },
                        unconsumed_single_use_ticket: None,
                    },
                })
            })?
    };
    let next_lru = next_lru_sequence(declaration, SeedHostOperationKind::PinCustody, state)?;
    if !to_evict.is_empty() {
        tracing::info!(
            setting = "plan_params.capacity_quota",
            evicted_voluntary_count = to_evict.len(),
            "evicted least-recently-used voluntary holdings to satisfy capacity quota"
        );
        for evict_key in to_evict {
            let _ = state.holdings.remove(&evict_key);
        }
        recompute_capacity_totals(state);
    }

    let prior_entry = state.holdings.get(&key).cloned();
    let merged_dep = prior_entry
        .as_ref()
        .and_then(|e| e.active.deployment_id.clone())
        .or_else(|| spec.deployment_id.clone())
        .or(ticket_deployment_id);
    let merged_kind = match &prior_entry {
        Some(ex) => ex.active.holding_kind.merge_retention(spec.holding_kind),
        None => spec.holding_kind,
    };
    let mut merged_locators = match &prior_entry {
        Some(ex) => merge_distinct_locators(&ex.active.locators, &spec.locators)
            .unwrap_or_else(|_| ex.active.locators.clone()),
        None => spec.locators.clone(),
    };
    if merged_locators.is_empty()
        && let Some(loc_form) = expected_output_form.emitted_locator_form()
        && let Ok(synth) = synthesize_emitted_locator(
            digest_secret,
            loc_form,
            spec.object_role,
            spec.root,
            merged_dep.as_ref(),
            spec.parameter_set_digest.as_ref(),
        )
    {
        merged_locators.push(synth);
    }

    let (custody_state, audit_status) = if is_compensable {
        (SeedHostCustodyState::Provisional, None)
    } else {
        (
            verified_state_for_directive(spec.seeding_directive),
            Some(audit_status_for_member(declaration)),
        )
    };
    let object_bytes = spec.object_bytes.clone().or_else(|| {
        prior_entry
            .as_ref()
            .and_then(|e| e.active.object_bytes.clone())
    });

    let active = StoredHoldingBaseline {
        object_role: spec.object_role,
        root: spec.root,
        deployment_id: merged_dep,
        parameter_set_digest: spec.parameter_set_digest.clone(),
        piece_geometry: spec.piece_geometry.clone(),
        total_byte_length: spec.total_byte_length,
        holding_kind: merged_kind,
        seeding_directive: spec.seeding_directive,
        custody_state,
        audit_status,
        locators: merged_locators,
        object_bytes,
        lru_sequence: next_lru,
    };
    let committed_baseline = if is_compensable {
        prior_entry.and_then(|e| {
            e.committed_baseline.or_else(|| {
                if e.active.custody_state.is_visible_in_archive() {
                    Some(e.active)
                } else {
                    None
                }
            })
        })
    } else {
        None
    };

    state.holdings.insert(
        key,
        StoredHoldingEntry {
            active: active.clone(),
            committed_baseline,
            pending_provisional_eviction: false,
        },
    );
    recompute_capacity_totals(state);

    let holding = materialize_holding_record(
        digest_secret,
        &active,
        plan_params,
        Some(expected_output_form),
    )
    .map_err(|b| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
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
        payload: SeedHostOutputPayload::CustodyPinned {
            holding,
            commit_receipt,
        },
        capacity_snapshot: snapshot,
    })
    .map_err(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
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

fn apply_finalize_custody(
    ctx: &CommitMutationParams<'_>,
    state: &mut SubstituteCustodyState,
    spec: &PendingSettlementSpec,
) -> Result<SeedHostOutput, SeedHostError> {
    let declaration = ctx.declaration;
    let digest_secret = ctx.digest_secret;
    let plan_params = ctx.plan_params;
    let expected_output_form = ctx.expected_output_form;
    let key = (spec.object_role, spec.root);
    let Some(entry) = state.holdings.get_mut(&key) else {
        let detail = SeedHostHoldingConflictDetail::new(SeedHostHoldingConflictDetailParams {
            role_metadata: role_metadata_for(spec.object_role, None),
            target_root: spec.root,
            deployment_id: None,
            expected_locator_shape: None,
            conflict_state: SeedHostHoldingConflictState::HoldingNotFound,
        });
        return Err(holding_conflict_error(
            declaration,
            SeedHostOperationKind::FinalizeCustody,
            detail,
            None,
        ));
    };
    let final_baseline = if entry.pending_provisional_eviction {
        let mut evicted_record = entry.active.clone();
        evicted_record.custody_state =
            verified_state_for_directive(evicted_record.seeding_directive);
        evicted_record.audit_status = Some(audit_status_for_member(declaration));
        let _ = state.holdings.remove(&key);
        recompute_capacity_totals(state);
        evicted_record
    } else {
        entry.active.custody_state = verified_state_for_directive(entry.active.seeding_directive);
        entry.active.audit_status = Some(audit_status_for_member(declaration));
        entry.committed_baseline = None;
        let cloned = entry.active.clone();
        recompute_capacity_totals(state);
        cloned
    };

    let holding = materialize_holding_record(
        digest_secret,
        &final_baseline,
        plan_params,
        Some(expected_output_form),
    )
    .map_err(|b| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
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
        payload: SeedHostOutputPayload::CustodyFinalized { holding },
        capacity_snapshot: snapshot,
    })
    .map_err(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::FinalizeCustody),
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

fn apply_compensate_custody(
    ctx: &CommitMutationParams<'_>,
    state: &mut SubstituteCustodyState,
    spec: &PendingSettlementSpec,
) -> Result<SeedHostOutput, SeedHostError> {
    let declaration = ctx.declaration;
    let plan_params = ctx.plan_params;
    let key = (spec.object_role, spec.root);
    let reclaimed_bytes = if let Some(entry) = state.holdings.remove(&key) {
        if entry.pending_provisional_eviction {
            let mut restored = entry;
            restored.pending_provisional_eviction = false;
            state.holdings.insert(key, restored);
            0_u64
        } else if let Some(baseline) = entry.committed_baseline {
            state.holdings.insert(
                key,
                StoredHoldingEntry {
                    active: baseline,
                    committed_baseline: None,
                    pending_provisional_eviction: false,
                },
            );
            0_u64
        } else {
            entry.active.total_byte_length
        }
    } else {
        0_u64
    };
    recompute_capacity_totals(state);

    let compensated_root = encode_root_product(
        spec.object_role,
        spec.root.scheme_id(),
        plan_params.merkle_codec_kind(),
        spec.root,
    )
    .map_err(|b| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::CompensateCustody),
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
        payload: SeedHostOutputPayload::CustodyCompensated {
            object_role: spec.object_role,
            compensated_root,
            reclaimed_bytes,
        },
        capacity_snapshot: snapshot,
    })
    .map_err(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::CompensateCustody),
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
