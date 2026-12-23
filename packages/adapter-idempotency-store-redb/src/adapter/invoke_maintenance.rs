//! `ListLapsedRecords` and `PurgeExpiredRecords` maintenance scan handlers for [`super`].

use at_rest_cipher_port::declaration::AtRestErasureReason;
use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, ServiceDeduplicationIdentity,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    DeduplicationDescriptorSummary, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, RecoveredSingleUseSlotSummary,
};
use idempotency_store_port::port::{
    ExpiredRecordsPurgedResponse, IdempotencyStoreOutput, IdempotencyStorePortReturn,
    LapsedRecordEntry, LapsedRecordFilter, LapsedRecordsListedResponse, LapsedSagaRunSummary,
    LapsedStageLeaseSummary, ListLapsedRecordsRequest, PurgeExpiredRecordsRequest,
};

use crate::error::RedbStorageFailureKind;
use crate::settings::RedbSettingKey;

use super::custody::CustodyContextSpec;
use super::custody_ops::erase_stored_custody_slot;
use super::inner_fs::{ensure_snapshot_loaded, persist_redb_snapshot};
use super::inner_ports::{
    check_call_deadline, emit_setting_event, lift_persist_failure, lift_pre_custody_cause,
    post_custody_storage_err, pre_custody_storage_err,
};
use super::interface::{StoredInFlightStageRow, StoredSagaRow, StoredStageRow};
use super::invoke_stage::OpRunContext;
use super::storage::{
    delete_saga_rows_in_snapshot, delete_stage_rows_in_snapshot, scan_saga_rows_after,
    scan_stage_rows_after,
};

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

fn stage_matches_filter(in_flight: &StoredInFlightStageRow, filter: &LapsedRecordFilter) -> bool {
    let summary = in_flight
        .deduplication_identity
        .as_ref()
        .map(DeduplicationDescriptorSummary::from_identity);
    if let Some(expected) = filter.deduplication_form
        && summary.as_ref().map(|s| s.deduplication_form) != Some(expected)
    {
        return false;
    }
    if let Some(expected) = filter.replay_keying_mode
        && summary.as_ref().and_then(|s| s.replay_keying_mode) != Some(expected)
    {
        return false;
    }
    if let Some(expected) = filter.caip2_namespace
        && summary.as_ref().and_then(|s| s.caip2_namespace) != Some(expected)
    {
        return false;
    }
    if let Some(expected) = filter.principal_form
        && summary.as_ref().and_then(|s| s.principal_form) != Some(expected)
    {
        return false;
    }
    if let Some(expected) = filter.minimum_settlement_tier
        && summary
            .as_ref()
            .and_then(|s| s.minimum_settlement_tier)
            .is_none_or(|actual| actual < expected)
    {
        return false;
    }
    if let Some(expected) = filter.pq_commitment_form
        && summary.as_ref().and_then(|s| s.pq_commitment_form) != Some(expected)
    {
        return false;
    }
    if let Some(expected) = filter.rotation_signer_scheme
        && summary.as_ref().and_then(|s| s.rotation_signer_scheme) != Some(expected)
    {
        return false;
    }
    if let Some(expected) = filter.commitment_scheme
        && summary.as_ref().and_then(|s| s.commitment_scheme) != Some(expected)
    {
        return false;
    }
    if let Some(expected_root) = filter.artifact_root
        && !matches!(
            &in_flight.deduplication_identity,
            Some(ServiceDeduplicationIdentity::MerkleArtifact { artifact_root })
                if *artifact_root == expected_root
        )
    {
        return false;
    }
    if let Some(expected_scope) = filter.custody_scope
        && !in_flight
            .custody_slots
            .iter()
            .any(|slot| slot.slot_form.single_use_scope() == expected_scope)
    {
        return false;
    }
    if let Some(expected_class) = filter.custody_class
        && !in_flight
            .custody_slots
            .iter()
            .any(|slot| slot_custody_class(slot.slot_form) == Some(expected_class))
    {
        return false;
    }
    if let Some(expected_issuance) = filter.issuance_secret_form
        && !in_flight.custody_slots.iter().any(|slot| {
            matches!(
                slot.slot_form,
                SingleUseCustodySlotForm::IssuanceSecret(form) if form == expected_issuance
            )
        })
    {
        return false;
    }
    true
}

pub(super) async fn handle_list_lapsed_records(
    ctx: OpRunContext<'_>,
    req: ListLapsedRecordsRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::ListLapsedRecords;
    let namespace = ctx.plan_params.namespace();
    let observed_at_unix_millis = ctx.observed_wall_now;
    let limit = usize::from(req.batch_limit);

    let snapshot = ensure_snapshot_loaded(ctx.adapter, ctx.call_key)
        .await
        .map_err(|cause| {
            lift_pre_custody_cause(
                ctx.adapter,
                op,
                Some(req.table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                cause,
                Vec::new(),
            )
        })?;
    check_call_deadline(
        ctx.adapter,
        ctx.call_key,
        ctx.started_monotonic,
        op,
        req.table_kind,
    )
    .await
    .map_err(|cause| {
        lift_pre_custody_cause(
            ctx.adapter,
            op,
            Some(req.table_kind),
            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            cause,
            Vec::new(),
        )
    })?;

    let mut entries = Vec::new();
    let mut has_more = false;
    let mut last_key: Option<StageIdempotencyKey> = None;

    match req.table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => {
            let rows = scan_stage_rows_after(&snapshot, namespace, req.resume_after_key).map_err(
                |kind| {
                    pre_custody_storage_err(
                        ctx.adapter,
                        op,
                        Some(req.table_kind),
                        IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                        kind,
                        Vec::new(),
                    )
                },
            )?;
            for (stage_key, row) in rows {
                let StoredStageRow::InFlight(in_flight) = row else {
                    continue;
                };
                if in_flight.lease.lease_expires_at_unix_millis() > observed_at_unix_millis {
                    continue;
                }
                if let Some(filter) = &req.filter
                    && !stage_matches_filter(&in_flight, filter)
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
        IdempotencyRecordTableKind::SagaRuns => {
            let filter_blocks = req
                .filter
                .as_ref()
                .is_some_and(filter_has_any_stage_predicate);
            if !filter_blocks {
                let rows = scan_saga_rows_after(&snapshot, namespace, req.resume_after_key)
                    .map_err(|kind| {
                        pre_custody_storage_err(
                            ctx.adapter,
                            op,
                            Some(req.table_kind),
                            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                            kind,
                            Vec::new(),
                        )
                    })?;
                for (run_key, row) in rows {
                    let StoredSagaRow::InFlight(in_flight) = row else {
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
        emit_setting_event("lease_duration_millis", op, req.table_kind);
    }
    if has_more
        || req.batch_limit
            == ctx
                .adapter
                .declaration
                .member_declaration()
                .max_scan_batch_records()
    {
        emit_setting_event(
            RedbSettingKey::MaxScanBatchRecords.name(),
            op,
            req.table_kind,
        );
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

pub(super) async fn handle_purge_expired_records(
    ctx: OpRunContext<'_>,
    req: PurgeExpiredRecordsRequest,
) -> IdempotencyStorePortReturn {
    let op = IdempotencyStoreOperationKind::PurgeExpiredRecords;
    let namespace = ctx.plan_params.namespace();
    let purged_at_unix_millis = ctx.observed_wall_now;
    let limit = usize::from(req.batch_limit);

    let snapshot = ensure_snapshot_loaded(ctx.adapter, ctx.call_key)
        .await
        .map_err(|cause| {
            lift_pre_custody_cause(
                ctx.adapter,
                op,
                Some(req.table_kind),
                IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                cause,
                Vec::new(),
            )
        })?;
    check_call_deadline(
        ctx.adapter,
        ctx.call_key,
        ctx.started_monotonic,
        op,
        req.table_kind,
    )
    .await
    .map_err(|cause| {
        lift_pre_custody_cause(
            ctx.adapter,
            op,
            Some(req.table_kind),
            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            cause,
            Vec::new(),
        )
    })?;

    let mut purged_record_count: u16 = 0;
    let mut erased_encrypted_slot_count: u32 = 0;
    let mut has_more_expired = false;

    match req.table_kind {
        IdempotencyRecordTableKind::StageLeasesAndOutcomes => {
            let rows = scan_stage_rows_after(&snapshot, namespace, None).map_err(|kind| {
                pre_custody_storage_err(
                    ctx.adapter,
                    op,
                    Some(req.table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    kind,
                    Vec::new(),
                )
            })?;
            let mut keys_to_evict = Vec::new();
            let mut rows_to_erase = Vec::new();
            for (stage_key, row) in rows {
                let StoredStageRow::Settled(settled) = row else {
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
                rows_to_erase.push((stage_key, *settled));
            }
            if !keys_to_evict.is_empty() {
                let new_snapshot = delete_stage_rows_in_snapshot(&snapshot, &keys_to_evict)
                    .map_err(|kind| {
                        pre_custody_storage_err(
                            ctx.adapter,
                            op,
                            Some(req.table_kind),
                            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                            kind,
                            Vec::new(),
                        )
                    })?;
                persist_redb_snapshot(ctx.adapter, ctx.call_key, new_snapshot)
                    .await
                    .map_err(|cause| {
                        lift_persist_failure(ctx.adapter, op, Some(req.table_kind), cause)
                    })?;
                for (stage_key, settled) in rows_to_erase {
                    let settled_ctx = CustodyContextSpec::SettledSingleUse {
                        stage_key,
                        fencing_token: settled.outcome_record.fencing_token(),
                        record_version: settled.outcome_record.record_version(),
                    };
                    for slot in settled.unclaimed_output_slots {
                        let erased = erase_stored_custody_slot(
                            ctx.adapter,
                            ctx.call_key,
                            ctx.observed_wall_now,
                            op,
                            settled_ctx,
                            AtRestErasureReason::LeaseExpired,
                            slot,
                        )
                        .await?;
                        if erased {
                            erased_encrypted_slot_count = erased_encrypted_slot_count
                                .checked_add(1_u32)
                                .ok_or_else(|| {
                                    post_custody_storage_err(
                                        ctx.adapter,
                                        op,
                                        Some(req.table_kind),
                                        IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                                        RedbStorageFailureKind::CustodyInvariant,
                                    )
                                })?;
                        }
                    }
                    erased_encrypted_slot_count = erased_encrypted_slot_count
                        .checked_add(settled.encrypted_multi_use_slot_count)
                        .ok_or_else(|| {
                            post_custody_storage_err(
                                ctx.adapter,
                                op,
                                Some(req.table_kind),
                                IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                                RedbStorageFailureKind::CustodyInvariant,
                            )
                        })?;
                    purged_record_count =
                        purged_record_count.checked_add(1_u16).ok_or_else(|| {
                            post_custody_storage_err(
                                ctx.adapter,
                                op,
                                Some(req.table_kind),
                                IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                                RedbStorageFailureKind::CustodyInvariant,
                            )
                        })?;
                }
            }
        }
        IdempotencyRecordTableKind::SagaRuns => {
            let rows = scan_saga_rows_after(&snapshot, namespace, None).map_err(|kind| {
                pre_custody_storage_err(
                    ctx.adapter,
                    op,
                    Some(req.table_kind),
                    IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    kind,
                    Vec::new(),
                )
            })?;
            let mut keys_to_evict = Vec::new();
            for (run_key, row) in rows {
                let StoredSagaRow::Terminal {
                    retention_expires_at_unix_millis,
                    ..
                } = row
                else {
                    continue;
                };
                if retention_expires_at_unix_millis > purged_at_unix_millis {
                    continue;
                }
                if keys_to_evict.len() == limit {
                    has_more_expired = true;
                    break;
                }
                keys_to_evict.push(run_key);
            }
            if !keys_to_evict.is_empty() {
                purged_record_count = u16::try_from(keys_to_evict.len()).unwrap_or(u16::MAX);
                let new_snapshot = delete_saga_rows_in_snapshot(&snapshot, &keys_to_evict)
                    .map_err(|kind| {
                        pre_custody_storage_err(
                            ctx.adapter,
                            op,
                            Some(req.table_kind),
                            IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                            kind,
                            Vec::new(),
                        )
                    })?;
                persist_redb_snapshot(ctx.adapter, ctx.call_key, new_snapshot)
                    .await
                    .map_err(|cause| {
                        lift_persist_failure(ctx.adapter, op, Some(req.table_kind), cause)
                    })?;
            }
        }
    }

    if purged_record_count > 0 {
        emit_setting_event("retention_duration_millis", op, req.table_kind);
    }
    if has_more_expired
        || req.batch_limit
            == ctx
                .adapter
                .declaration
                .member_declaration()
                .max_scan_batch_records()
    {
        emit_setting_event(
            RedbSettingKey::MaxScanBatchRecords.name(),
            op,
            req.table_kind,
        );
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
