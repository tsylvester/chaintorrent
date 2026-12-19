//! Isolated working-snapshot staging, deterministic checkpoint state-digest calculation, settlement-envelope
//! builders, and single-use custody commitment helpers for [`super::InMemoryStoragePort`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use crate::declaration::{
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, SingleUseCheckpointTicketView,
    StorageCheckpointForm, StorageCheckpointRequestView, StorageHoldingKind,
    StorageKeyedRecordEntryView, StorageRootIdentifier, StorageSchemaVersion, StorageTableId,
    StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionRequestView,
};
use crate::error::{StorageFailedOperationForm, StorageSingleUseInput, StorageUnconsumedInputs};

use super::interface::{
    DomainConflictFailure, IdempotencyRecord, InternalCpStagingReturn,
    InternalEnvelopeMemberReturn, InternalTxStagingReturn, InternalUnitMemberReturn,
    StagedCheckpointEffect, StagedTransactionOutcome, StorageCheckpointKey,
    StorageSubstituteMemberError, StoreTableMap, StoredCheckpointRecord, SubstituteStoreState,
};

impl SubstituteStoreState {
    pub(super) fn advance_commit_timestamp(&mut self, floor_hint: u64) -> u64 {
        let candidate = self
            .next_commit_unix_millis
            .saturating_add(1)
            .max(floor_hint)
            .max(MIN_STORAGE_UNIX_MILLIS);
        self.next_commit_unix_millis = candidate;
        candidate
    }
}

impl IdempotencyRecord {
    pub(super) const fn operation_form(&self) -> StorageFailedOperationForm {
        match self {
            Self::InFlightLease { operation_form, .. }
            | Self::ObservedFailure { operation_form, .. }
            | Self::ClaimedSingleUseOutput { operation_form, .. }
            | Self::SettledOutput { operation_form, .. } => *operation_form,
        }
    }

    pub(super) const fn input_fingerprint(&self) -> InputFingerprint {
        match self {
            Self::InFlightLease {
                input_fingerprint, ..
            }
            | Self::ObservedFailure {
                input_fingerprint, ..
            }
            | Self::ClaimedSingleUseOutput {
                input_fingerprint, ..
            }
            | Self::SettledOutput {
                input_fingerprint, ..
            } => *input_fingerprint,
        }
    }
}

pub(super) fn build_observed_failure_envelope(
    record_version: SettlementOutcomeRecordVersion,
    authoritative_fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    observed_fact_kind: ObservedSettlementFactKind,
) -> InternalEnvelopeMemberReturn {
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: observed_fact_kind,
            observed_at_unix_millis: settled_at_unix_millis,
            observed_fact_bytes: Vec::new(),
        })
        .map_err(StorageSubstituteMemberError::IdempotencyPrimitive)?;
    SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version,
        fencing_token: authoritative_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observation),
    })
    .map_err(StorageSubstituteMemberError::IdempotencyPrimitive)
}

pub(super) fn build_output_products_envelope(
    authoritative_fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    slot_summary_bytes: Vec<u8>,
) -> InternalEnvelopeMemberReturn {
    let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: slot_summary_bytes,
    })
    .map_err(StorageSubstituteMemberError::IdempotencyPrimitive)?;
    SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: authoritative_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    })
    .map_err(StorageSubstituteMemberError::IdempotencyPrimitive)
}

pub(super) fn commit_all_single_use_inputs(
    unconsumed: StorageUnconsumedInputs,
) -> InternalUnitMemberReturn {
    let params = SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    };
    for item in unconsumed.into_vec() {
        match item {
            StorageSingleUseInput::CheckpointTicket(ticket) => {
                ticket.commit(params).map_err(|err| {
                    StorageSubstituteMemberError::Declaration(err.reason().clone())
                })?;
            }
            StorageSingleUseInput::DeploymentId(deploy) => {
                deploy.commit(params).map_err(|err| {
                    StorageSubstituteMemberError::DeploymentIdentity(err.reason().clone())
                })?;
            }
            StorageSingleUseInput::BoundaryWrapper(wrapper) => {
                wrapper
                    .commit(params)
                    .map_err(|err| StorageSubstituteMemberError::SingleUseWrapper(err.reason))?;
            }
        }
    }
    Ok(())
}

fn mix_digest_byte(digest: &mut [u8; STORAGE_BYTES64_WIDTH], cursor: &mut usize, byte: u8) {
    let idx = *cursor;
    let prev = digest[idx];
    let raw_neighbor = idx.saturating_add(13);
    let neighbor_idx = raw_neighbor
        .checked_sub(STORAGE_BYTES64_WIDTH)
        .unwrap_or(raw_neighbor);
    let mixed = prev
        .wrapping_mul(31_u8)
        .wrapping_add(byte)
        .wrapping_add(17_u8);
    digest[idx] = mixed;
    digest[neighbor_idx] ^= mixed.rotate_left(3);
    let next_idx = idx.saturating_add(1);
    *cursor = if next_idx >= STORAGE_BYTES64_WIDTH {
        0_usize
    } else {
        next_idx
    };
}

pub(super) fn compute_checkpoint_state_digest(
    store_root: StorageRootIdentifier,
    schema_version: StorageSchemaVersion,
    table_schemas: &BTreeSet<StorageTableSchemaForm>,
    root_tables: &StoreTableMap,
) -> [u8; STORAGE_BYTES64_WIDTH] {
    let mut digest = [0_u8; STORAGE_BYTES64_WIDTH];
    let mut cursor = 0_usize;
    mix_digest_byte(&mut digest, &mut cursor, store_root.wire_code());
    mix_digest_byte(&mut digest, &mut cursor, schema_version.wire_code());
    for schema in table_schemas {
        mix_digest_byte(&mut digest, &mut cursor, schema.wire_code());
    }
    for (schema, rows) in root_tables {
        mix_digest_byte(&mut digest, &mut cursor, schema.wire_code());
        let row_count_u32 = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        for b in row_count_u32.to_be_bytes() {
            mix_digest_byte(&mut digest, &mut cursor, b);
        }
        for key_bytes in rows.keys() {
            for &b in key_bytes {
                mix_digest_byte(&mut digest, &mut cursor, b);
            }
        }
    }
    if digest == [0_u8; STORAGE_BYTES64_WIDTH] {
        digest[0] = 0xA5_u8;
    }
    digest
}

fn merge_holding_option(
    current: Option<StorageHoldingKind>,
    candidate: StorageHoldingKind,
) -> Option<StorageHoldingKind> {
    Some(match current {
        None => candidate,
        Some(prev) => prev.merge_retention(candidate),
    })
}

pub(super) fn stage_transaction_operations(
    tables: &StoreTableMap,
    tx_form: StorageTransactionForm,
    tx_view: &StorageTransactionRequestView,
) -> InternalTxStagingReturn {
    let table_schema = tx_form.table_schema();
    let mut working_table = tables.get(&table_schema).cloned().unwrap_or_default();
    let mut batch_holding: Option<StorageHoldingKind> = None;

    for op in &tx_view.operations {
        match op {
            StorageTableOperationView::GetByKey { key } => {
                let _ = key
                    .canonical_sort_bytes()
                    .map_err(|err| DomainConflictFailure {
                        member_error: StorageSubstituteMemberError::Declaration(err),
                        observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    })?;
            }
            StorageTableOperationView::RangeScan {
                start_key_inclusive,
                end_key_inclusive,
                ..
            } => {
                let _ = start_key_inclusive.canonical_sort_bytes().map_err(|err| {
                    DomainConflictFailure {
                        member_error: StorageSubstituteMemberError::Declaration(err),
                        observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    }
                })?;
                let _ = end_key_inclusive.canonical_sort_bytes().map_err(|err| {
                    DomainConflictFailure {
                        member_error: StorageSubstituteMemberError::Declaration(err),
                        observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    }
                })?;
            }
            StorageTableOperationView::UpsertRecord { key, record } => {
                let sort_bytes =
                    key.canonical_sort_bytes()
                        .map_err(|err| DomainConflictFailure {
                            member_error: StorageSubstituteMemberError::Declaration(err),
                            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        })?;
                if let StorageTableRecordView::CiphertextHolding(ct) = record {
                    batch_holding = merge_holding_option(batch_holding, ct.holding_kind);
                }
                working_table.insert(
                    sort_bytes,
                    StorageKeyedRecordEntryView {
                        key: key.clone(),
                        record: record.clone(),
                    },
                );
            }
            StorageTableOperationView::CompareAndSwapRecord {
                key,
                expected_existing,
                replacement,
            } => {
                let sort_bytes =
                    key.canonical_sort_bytes()
                        .map_err(|err| DomainConflictFailure {
                            member_error: StorageSubstituteMemberError::Declaration(err),
                            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        })?;
                let current = working_table.get(&sort_bytes).map(|entry| &entry.record);
                if current != expected_existing.as_ref() {
                    let observed_fact_kind = if current.is_some() {
                        ObservedSettlementFactKind::CounterpartyStateOccupied
                    } else {
                        ObservedSettlementFactKind::NoEffectObserved
                    };
                    return Err(DomainConflictFailure {
                        member_error: StorageSubstituteMemberError::CompareAndSwapConflict {
                            table_schema,
                        },
                        observed_fact_kind,
                    });
                }
                if let StorageTableRecordView::CiphertextHolding(ct) = replacement {
                    batch_holding = merge_holding_option(batch_holding, ct.holding_kind);
                }
                working_table.insert(
                    sort_bytes,
                    StorageKeyedRecordEntryView {
                        key: key.clone(),
                        record: replacement.clone(),
                    },
                );
            }
            StorageTableOperationView::DeleteByKey { key } => {
                let sort_bytes =
                    key.canonical_sort_bytes()
                        .map_err(|err| DomainConflictFailure {
                            member_error: StorageSubstituteMemberError::Declaration(err),
                            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        })?;
                working_table.remove(&sort_bytes);
            }
        }
    }

    let retained_holding_kind = if table_schema.table_id() == StorageTableId::CiphertextIndex {
        match batch_holding {
            Some(merged) => Some(merged),
            None => {
                let mut table_holding = None;
                for entry in working_table.values() {
                    if let StorageTableRecordView::CiphertextHolding(ct) = &entry.record {
                        table_holding = merge_holding_option(table_holding, ct.holding_kind);
                    }
                }
                table_holding
            }
        }
    } else {
        None
    };
    let applied_operation_count = u16::try_from(tx_view.operations.len()).unwrap_or(1_u16);

    Ok(StagedTransactionOutcome {
        table_schema,
        working_table,
        applied_operation_count,
        retained_holding_kind,
    })
}

pub(super) fn stage_checkpoint_mutation(
    guard: &SubstituteStoreState,
    cp_form: StorageCheckpointForm,
    request_view: &StorageCheckpointRequestView,
    ticket_view: Option<SingleUseCheckpointTicketView>,
) -> InternalCpStagingReturn {
    let store_root = cp_form.store_root();
    let key = StorageCheckpointKey {
        store_root,
        checkpoint_id_bytes64: request_view.checkpoint_id_bytes64,
    };
    let verified_table_count = u16::try_from(request_view.table_schemas.len()).unwrap_or(1_u16);

    match cp_form {
        StorageCheckpointForm::CreateCheckpoint { schema_version, .. } => {
            if guard.checkpoints.contains_key(&key) {
                return Err(DomainConflictFailure {
                    member_error: StorageSubstituteMemberError::DuplicateCheckpointIdentifier {
                        store_root,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                });
            }
            let root_tables_snapshot: StoreTableMap = guard
                .tables
                .iter()
                .filter(|(schema, _)| schema.store_root() == store_root)
                .map(|(schema, rows)| (*schema, rows.clone()))
                .collect();
            let state_digest_bytes64 = compute_checkpoint_state_digest(
                store_root,
                schema_version,
                &request_view.table_schemas,
                &root_tables_snapshot,
            );
            Ok(StagedCheckpointEffect::InsertCheckpoint {
                key,
                record: StoredCheckpointRecord::ConsistentSnapshot {
                    schema_version,
                    verified_table_count,
                    state_digest_bytes64,
                    table_schemas: request_view.table_schemas.clone(),
                    root_tables_snapshot,
                },
                verified_table_count,
                state_digest_bytes64,
            })
        }
        StorageCheckpointForm::PrepareMigration {
            source_version,
            target_version,
            ..
        } => {
            if guard.checkpoints.contains_key(&key) {
                return Err(DomainConflictFailure {
                    member_error: StorageSubstituteMemberError::DuplicateCheckpointIdentifier {
                        store_root,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                });
            }
            let Some(tv) = ticket_view else {
                return Err(DomainConflictFailure {
                    member_error: StorageSubstituteMemberError::MigrationTargetOrNonceConflict {
                        checkpoint_form: cp_form,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                });
            };
            let root_tables_snapshot: StoreTableMap = guard
                .tables
                .iter()
                .filter(|(schema, _)| schema.store_root() == store_root)
                .map(|(schema, rows)| (*schema, rows.clone()))
                .collect();
            let state_digest_bytes64 = compute_checkpoint_state_digest(
                store_root,
                source_version,
                &request_view.table_schemas,
                &root_tables_snapshot,
            );
            Ok(StagedCheckpointEffect::InsertCheckpoint {
                key,
                record: StoredCheckpointRecord::Migration {
                    source_version,
                    target_version,
                    verified_table_count,
                    state_digest_bytes64,
                    migration_target_commitment: tv.migration_target_commitment,
                    prepare_presence_nonce: tv.presence_nonce,
                    committed: false,
                },
                verified_table_count,
                state_digest_bytes64,
            })
        }
        StorageCheckpointForm::CommitMigration {
            source_version,
            target_version,
            ..
        } => {
            let Some(tv) = ticket_view else {
                return Err(DomainConflictFailure {
                    member_error: StorageSubstituteMemberError::MigrationTargetOrNonceConflict {
                        checkpoint_form: cp_form,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                });
            };
            match guard.checkpoints.get(&key) {
                Some(StoredCheckpointRecord::Migration {
                    source_version: prep_src,
                    target_version: prep_tgt,
                    state_digest_bytes64: prep_digest,
                    migration_target_commitment,
                    prepare_presence_nonce,
                    committed: false,
                    ..
                }) if *prep_src == source_version
                    && *prep_tgt == target_version
                    && *migration_target_commitment == tv.migration_target_commitment
                    && *prepare_presence_nonce != tv.presence_nonce =>
                {
                    let mut state_digest_bytes64 = *prep_digest;
                    state_digest_bytes64[0] ^= target_version.wire_code();
                    if state_digest_bytes64 == [0_u8; STORAGE_BYTES64_WIDTH] {
                        state_digest_bytes64[0] = 0x5C_u8;
                    }
                    Ok(StagedCheckpointEffect::CommitMigration {
                        key,
                        store_root,
                        target_version,
                        verified_table_count,
                        state_digest_bytes64,
                    })
                }
                Some(
                    StoredCheckpointRecord::ConsistentSnapshot { .. }
                    | StoredCheckpointRecord::Migration { .. },
                ) => Err(DomainConflictFailure {
                    member_error: StorageSubstituteMemberError::MigrationTargetOrNonceConflict {
                        checkpoint_form: cp_form,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                }),
                None => Err(DomainConflictFailure {
                    member_error: StorageSubstituteMemberError::MigrationTargetOrNonceConflict {
                        checkpoint_form: cp_form,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                }),
            }
        }
        StorageCheckpointForm::RollbackCheckpoint { target_version, .. } => {
            match guard.checkpoints.get(&key) {
                Some(StoredCheckpointRecord::ConsistentSnapshot {
                    schema_version: actual_version,
                    state_digest_bytes64,
                    root_tables_snapshot,
                    ..
                }) => {
                    if *actual_version != target_version {
                        return Err(DomainConflictFailure {
                            member_error: StorageSubstituteMemberError::CheckpointVersionMismatch {
                                store_root,
                                expected_version: target_version,
                                actual_version: *actual_version,
                            },
                            observed_fact_kind:
                                ObservedSettlementFactKind::CounterpartyStateOccupied,
                        });
                    }
                    Ok(StagedCheckpointEffect::RestoreRoot {
                        store_root,
                        target_version,
                        root_tables_snapshot: root_tables_snapshot.clone(),
                        verified_table_count,
                        state_digest_bytes64: *state_digest_bytes64,
                    })
                }
                Some(StoredCheckpointRecord::Migration { .. }) | None => {
                    Err(DomainConflictFailure {
                        member_error: StorageSubstituteMemberError::CheckpointNotFound {
                            store_root,
                        },
                        observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    })
                }
            }
        }
        StorageCheckpointForm::VerifyCheckpoint { .. } => Err(DomainConflictFailure {
            member_error: StorageSubstituteMemberError::CheckpointNotFound { store_root },
            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        }),
    }
}
