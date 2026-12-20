//! `ListLapsedRecords` (bounded cursor pagination and closed `LapsedRecordFilter` matching) and `PurgeExpiredRecords` (settled-only eviction preserving unsettled and `EscalatedUnresolvable` runs) for [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, ServiceDeduplicationIdentity,
    SingleUseCustodySlotForm,
};
use crate::error::{
    DeduplicationDescriptorSummary, IdempotencyStorePostCustodyDisposition,
    RecoveredSingleUseSlotSummary,
};
use crate::port::{
    ExpiredRecordsPurgedResponse, IdempotencyStoreOutput, IdempotencyStorePortReturn,
    LapsedRecordEntry, LapsedRecordFilter, LapsedRecordsListedResponse, LapsedSagaRunSummary,
    LapsedStageLeaseSummary, ListLapsedRecordsRequest, PurgeExpiredRecordsRequest,
};

use super::custody_codec::scrub_persisted_slots;
use super::intake_and_tracing::{emit_setting_event, post_custody_member_err};
use super::interface::{IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState};
use super::interface_substitute::{StoredInFlightStage, StoredSagaRecord, StoredStageRecord};
use super::invoke_stage::InvokeContext;

const fn filter_has_any_stage_predicate(filter: &LapsedRecordFilter) -> bool {
    filter.deduplication_form.is_some()
        || filter.replay_keying_mode.is_some()
        || filter.caip2_namespace.is_some()
        || filter.principal_form.is_some()
        || filter.minimum_settlement_tier.is_some()
        || filter.pq_commitment_form.is_some()
        || filter.rotation_signer_scheme.is_some()
        || filter.commitment_scheme.is_some()
        || filter.artifact_root.is_some()
        || filter.custody_scope.is_some()
        || filter.custody_class.is_some()
        || filter.issuance_secret_form.is_some()
}

fn slot_custody_class(slot_form: SingleUseCustodySlotForm) -> Option<SecretCustodyClass> {
    match slot_form {
        SingleUseCustodySlotForm::RawWrapper(form) => form.custody_class(),
        SingleUseCustodySlotForm::IssuanceSecret(_) => Some(SecretCustodyClass::CustodyProtected),
        SingleUseCustodySlotForm::DeploymentAllocation(_)
        | SingleUseCustodySlotForm::SignedIntent(_)
        | SingleUseCustodySlotForm::ClaimVoucher(_) => None,
    }
}

fn stage_matches_filter(in_flight: &StoredInFlightStage, filter: &LapsedRecordFilter) -> bool {
    let summary = in_flight
        .deduplication_identity
        .as_ref()
        .map(DeduplicationDescriptorSummary::from_identity);

    if let Some(expected_form) = filter.deduplication_form
        && summary.as_ref().map(|s| s.deduplication_form) != Some(expected_form)
    {
        return false;
    }
    if let Some(expected_mode) = filter.replay_keying_mode
        && summary.as_ref().and_then(|s| s.replay_keying_mode) != Some(expected_mode)
    {
        return false;
    }
    if let Some(expected_ns) = filter.caip2_namespace
        && summary.as_ref().and_then(|s| s.caip2_namespace) != Some(expected_ns)
    {
        return false;
    }
    if let Some(expected_principal) = filter.principal_form
        && summary.as_ref().and_then(|s| s.principal_form) != Some(expected_principal)
    {
        return false;
    }
    if let Some(expected_tier) = filter.minimum_settlement_tier
        && summary
            .as_ref()
            .and_then(|s| s.minimum_settlement_tier)
            .is_none_or(|actual_tier| actual_tier < expected_tier)
    {
        return false;
    }
    if let Some(expected_pq) = filter.pq_commitment_form
        && summary.as_ref().and_then(|s| s.pq_commitment_form) != Some(expected_pq)
    {
        return false;
    }
    if let Some(expected_scheme) = filter.rotation_signer_scheme
        && summary.as_ref().and_then(|s| s.rotation_signer_scheme) != Some(expected_scheme)
    {
        return false;
    }
    if let Some(expected_commit) = filter.commitment_scheme
        && summary.as_ref().and_then(|s| s.commitment_scheme) != Some(expected_commit)
    {
        return false;
    }
    if let Some(expected_root) = filter.artifact_root {
        let root_match = matches!(
            &in_flight.deduplication_identity,
            Some(ServiceDeduplicationIdentity::MerkleArtifact { artifact_root })
                if *artifact_root == expected_root
        );
        if !root_match {
            return false;
        }
    }
    if let Some(expected_scope) = filter.custody_scope {
        let matched = in_flight
            .custody_slots
            .iter()
            .any(|slot| slot.slot_form.single_use_scope() == expected_scope);
        if !matched {
            return false;
        }
    }
    if let Some(expected_class) = filter.custody_class {
        let matched = in_flight
            .custody_slots
            .iter()
            .any(|slot| slot_custody_class(slot.slot_form) == Some(expected_class));
        if !matched {
            return false;
        }
    }
    if let Some(expected_issuance) = filter.issuance_secret_form {
        let matched = in_flight.custody_slots.iter().any(|slot| {
            matches!(
                slot.slot_form,
                SingleUseCustodySlotForm::IssuanceSecret(form) if form == expected_issuance
            )
        });
        if !matched {
            return false;
        }
    }
    true
}

pub(super) fn handle_list_lapsed_records(
    ctx: InvokeContext<'_>,
    req: ListLapsedRecordsRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::ListLapsedRecords;
    let member_id = ctx.substitute.declaration.identifier();
    let namespace = ctx.plan_params.namespace();
    let observed_at_unix_millis = ctx.state.current_unix_millis;
    let limit = usize::from(req.batch_limit);

    let mut entries = Vec::new();
    let mut has_more = false;
    let mut last_key: Option<StageIdempotencyKey> = None;

    match req.table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => {
            if let Some(ns_map) = ctx.state.stage_records.get(namespace) {
                for (&stage_key, record) in ns_map {
                    if let Some(cursor) = req.resume_after_key
                        && stage_key <= cursor
                    {
                        continue;
                    }
                    let StoredStageRecord::InFlight(in_flight) = record else {
                        continue;
                    };
                    if in_flight.lease.lease_expires_at_unix_millis() > observed_at_unix_millis {
                        continue;
                    }
                    if let Some(filter) = &req.filter
                        && !stage_matches_filter(in_flight, filter)
                    {
                        continue;
                    }
                    if entries.len() == limit {
                        has_more = true;
                        break;
                    }
                    let custodied_slot_summaries = in_flight
                        .custody_slots
                        .iter()
                        .map(|slot| {
                            RecoveredSingleUseSlotSummary::from_slot_form(
                                slot.slot_index,
                                slot.slot_form,
                            )
                        })
                        .collect();
                    let deduplication_summary = in_flight
                        .deduplication_identity
                        .as_ref()
                        .map(DeduplicationDescriptorSummary::from_identity);
                    entries.push(LapsedRecordEntry::StageLease(Box::new(
                        LapsedStageLeaseSummary {
                            stage_key,
                            lapsed_fencing_token: in_flight.lease.active_fencing_token(),
                            lease_expires_at_unix_millis: in_flight
                                .lease
                                .lease_expires_at_unix_millis(),
                            input_fingerprint: in_flight.input_fingerprint.composite_fingerprint(),
                            deduplication_summary,
                            custodied_slot_summaries,
                        },
                    )));
                    last_key = Some(stage_key);
                }
            }
        }
        IdempotencyRecordTableKind::SagaRuns => {
            let filter_blocks_saga = req
                .filter
                .as_ref()
                .is_some_and(filter_has_any_stage_predicate);
            if !filter_blocks_saga && let Some(ns_map) = ctx.state.saga_records.get(namespace) {
                for (&run_key, record) in ns_map {
                    if let Some(cursor) = req.resume_after_key
                        && run_key <= cursor
                    {
                        continue;
                    }
                    let StoredSagaRecord::InFlight(in_flight) = record else {
                        continue;
                    };
                    if in_flight.lease_expires_at_unix_millis() > observed_at_unix_millis {
                        continue;
                    }
                    if entries.len() == limit {
                        has_more = true;
                        break;
                    }
                    entries.push(LapsedRecordEntry::SagaRun(Box::new(LapsedSagaRunSummary {
                        progress_record: in_flight.progress_record().clone(),
                        lapsed_fencing_token: in_flight.active_fencing_token(),
                        lease_expires_at_unix_millis: in_flight.lease_expires_at_unix_millis(),
                    })));
                    last_key = Some(run_key);
                }
            }
        }
    }

    if !entries.is_empty() {
        emit_setting_event("timing_policy.lease_duration_millis", op);
    }
    if has_more || req.batch_limit == ctx.substitute.declaration.max_scan_batch_records() {
        emit_setting_event("declaration.max_scan_batch_records", op);
    }

    if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op },
        ));
    }

    Ok(IdempotencyStoreOutput::LapsedRecordsListed(Box::new(
        LapsedRecordsListedResponse {
            output_form: ctx.output_form,
            table_kind: req.table_kind,
            observed_at_unix_millis,
            entries,
            next_cursor: if has_more { last_key } else { None },
        },
    )))
}

pub(super) fn handle_purge_expired_records(
    ctx: InvokeContext<'_>,
    req: PurgeExpiredRecordsRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::PurgeExpiredRecords;
    let member_id = ctx.substitute.declaration.identifier();
    let namespace = ctx.plan_params.namespace().clone();
    let purged_at_unix_millis = ctx.state.current_unix_millis;
    let limit = usize::from(req.batch_limit);

    if ctx.state.active_state == IdempotencyStoreSubstituteState::AmbiguousAfterCustodyCommit {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::InFlightCommitInterrupted { operation_kind: op },
        ));
    }

    let mut purged_record_count: u16 = 0;
    let mut erased_encrypted_slot_count: u32 = 0;
    let mut has_more_expired = false;

    match req.table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => {
            let mut keys_to_evict = Vec::new();
            if let Some(ns_map) = ctx.state.stage_records.get(&namespace) {
                for (&stage_key, record) in ns_map {
                    let StoredStageRecord::Settled(settled) = record else {
                        continue;
                    };
                    if settled.retention_expires_at_unix_millis > purged_at_unix_millis {
                        continue;
                    }
                    if keys_to_evict.len() == limit {
                        has_more_expired = true;
                        break;
                    }
                    keys_to_evict.push(stage_key);
                }
            }
            if let Some(ns_map) = ctx.state.stage_records.get_mut(&namespace) {
                for key in keys_to_evict {
                    if let Some(StoredStageRecord::Settled(settled)) = ns_map.remove(&key) {
                        let mut unclaimed: Vec<_> =
                            settled.unclaimed_output_slots.into_values().collect();
                        let erased_unclaimed = scrub_persisted_slots(&mut unclaimed);
                        ctx.state.active_encrypted_custody_slot_count = ctx
                            .state
                            .active_encrypted_custody_slot_count
                            .saturating_sub(erased_unclaimed);
                        let erased_total =
                            erased_unclaimed.saturating_add(settled.encrypted_multi_use_slot_count);
                        ctx.state.erased_encrypted_custody_slot_count = ctx
                            .state
                            .erased_encrypted_custody_slot_count
                            .saturating_add(erased_total);
                        erased_encrypted_slot_count =
                            erased_encrypted_slot_count.saturating_add(erased_total);
                        purged_record_count = purged_record_count.saturating_add(1);
                    }
                }
            }
        }
        IdempotencyRecordTableKind::SagaRuns => {
            let mut keys_to_evict = Vec::new();
            if let Some(ns_map) = ctx.state.saga_records.get(&namespace) {
                for (&run_key, record) in ns_map {
                    let StoredSagaRecord::Terminal {
                        retention_expires_at_unix_millis,
                        ..
                    } = record
                    else {
                        continue;
                    };
                    if *retention_expires_at_unix_millis > purged_at_unix_millis {
                        continue;
                    }
                    if keys_to_evict.len() == limit {
                        has_more_expired = true;
                        break;
                    }
                    keys_to_evict.push(run_key);
                }
            }
            if let Some(ns_map) = ctx.state.saga_records.get_mut(&namespace) {
                for key in keys_to_evict {
                    if ns_map.remove(&key).is_some() {
                        purged_record_count = purged_record_count.saturating_add(1);
                    }
                }
            }
        }
    }

    if purged_record_count > 0 {
        emit_setting_event("timing_policy.retention_duration_millis", op);
    }
    if has_more_expired || req.batch_limit == ctx.substitute.declaration.max_scan_batch_records() {
        emit_setting_event("declaration.max_scan_batch_records", op);
    }

    if ctx.state.active_state == IdempotencyStoreSubstituteState::PostSettlementNotificationLost {
        return Err(post_custody_member_err(
            IdempotencyStorePostCustodyDisposition::SettledPostEffect,
            op,
            member_id,
            IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped { operation_kind: op },
        ));
    }

    Ok(IdempotencyStoreOutput::ExpiredRecordsPurged(
        ExpiredRecordsPurgedResponse {
            output_form: ctx.output_form,
            table_kind: req.table_kind,
            purged_at_unix_millis,
            purged_record_count,
            erased_encrypted_slot_count,
            has_more_expired,
        },
    ))
}
