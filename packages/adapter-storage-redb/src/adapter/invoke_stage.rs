//! Isolated transaction and checkpoint staging, `SW-05@v2` holding retention merge, deterministic
//! state digest computation, and monotonic fencing-token updates for [`super::RedbStorageAdapter`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, ObservedSettlementFactKind,
};
use storage_port::declaration::{
    STORAGE_BYTES64_WIDTH, SingleUseCheckpointTicketView, StorageCheckpointForm,
    StorageCheckpointRequestView, StorageDeclaration, StorageHoldingKind,
    StorageKeyedRecordEntryView, StorageRootIdentifier, StorageSchemaVersion, StorageTableId,
    StorageTableOperationView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionRequestView,
};

use crate::error::{RedbStorageError, RedbTableInvariantViolation};

use super::engine_backend::{
    RedbEngineState, RootTablesSnapshot, StorageCheckpointKey, StoredCheckpointRecord, TableRowMap,
};

pub(super) struct StagedTxWork {
    pub(super) table_schema: StorageTableSchemaForm,
    pub(super) working_table: TableRowMap,
    pub(super) applied_operation_count: u16,
    pub(super) retained_holding_kind: Option<StorageHoldingKind>,
}

pub(super) enum StagedCpWork {
    InsertCheckpoint {
        key: StorageCheckpointKey,
        record: StoredCheckpointRecord,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    },
    CommitMigration {
        key: StorageCheckpointKey,
        store_root: StorageRootIdentifier,
        target_version: StorageSchemaVersion,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    },
    RestoreRoot {
        store_root: StorageRootIdentifier,
        target_version: StorageSchemaVersion,
        root_tables_snapshot: RootTablesSnapshot,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    },
}

pub(super) struct ConflictError {
    pub(super) error: RedbStorageError,
    pub(super) observed_fact_kind: ObservedSettlementFactKind,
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

fn compute_state_digest(
    store_root: StorageRootIdentifier,
    schema_version: StorageSchemaVersion,
    table_schemas: &BTreeSet<StorageTableSchemaForm>,
    root_tables: &RootTablesSnapshot,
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
        let row_count = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        for b in row_count.to_be_bytes() {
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

pub(super) fn compute_tx_digest(
    store_root: StorageRootIdentifier,
    sequence: u64,
    table_schema: StorageTableSchemaForm,
    rows: &TableRowMap,
) -> [u8; STORAGE_BYTES64_WIDTH] {
    let mut digest = [0_u8; STORAGE_BYTES64_WIDTH];
    let mut cursor = 0_usize;
    mix_digest_byte(&mut digest, &mut cursor, store_root.wire_code());
    mix_digest_byte(&mut digest, &mut cursor, table_schema.wire_code());
    for b in sequence.to_be_bytes() {
        mix_digest_byte(&mut digest, &mut cursor, b);
    }
    let row_count = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    for b in row_count.to_be_bytes() {
        mix_digest_byte(&mut digest, &mut cursor, b);
    }
    for key_bytes in rows.keys() {
        for &b in key_bytes {
            mix_digest_byte(&mut digest, &mut cursor, b);
        }
    }
    if digest == [0_u8; STORAGE_BYTES64_WIDTH] {
        digest[0] = 0x5A_u8;
    }
    digest
}

fn merge_holding(
    current: Option<StorageHoldingKind>,
    candidate: StorageHoldingKind,
) -> Option<StorageHoldingKind> {
    Some(match current {
        None => candidate,
        Some(prev) => prev.merge_retention(candidate),
    })
}

pub(super) fn update_fencing_high_water(
    current: &mut Option<FencingToken>,
    candidate: FencingToken,
) {
    *current = Some(match *current {
        Some(prev) => match candidate.compare_to_grant(prev) {
            FencingTokenComparison::Superseded | FencingTokenComparison::Current => prev,
            FencingTokenComparison::AheadOfGrant => candidate,
        },
        None => candidate,
    });
}

pub(super) fn stage_tx_operations(
    state: &RedbEngineState,
    tx_form: StorageTransactionForm,
    tx_view: &StorageTransactionRequestView,
) -> Result<StagedTxWork, ConflictError> {
    let table_schema = tx_form.table_schema();
    let table_id = table_schema.table_id();
    let mut working_table = state
        .read_table_rows(table_schema)
        .map_err(|error| ConflictError {
            error,
            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        })?;
    let mut batch_holding: Option<StorageHoldingKind> = None;

    for op in &tx_view.operations {
        match op {
            StorageTableOperationView::GetByKey { key } => {
                let _ = key.canonical_sort_bytes().map_err(|err| ConflictError {
                    error: RedbStorageError::StorageDeclaration(Box::new(err)),
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })?;
            }
            StorageTableOperationView::RangeScan {
                start_key_inclusive,
                end_key_inclusive,
                ..
            } => {
                let _ =
                    start_key_inclusive
                        .canonical_sort_bytes()
                        .map_err(|err| ConflictError {
                            error: RedbStorageError::StorageDeclaration(Box::new(err)),
                            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                        })?;
                let _ = end_key_inclusive
                    .canonical_sort_bytes()
                    .map_err(|err| ConflictError {
                        error: RedbStorageError::StorageDeclaration(Box::new(err)),
                        observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    })?;
            }
            StorageTableOperationView::UpsertRecord { key, record } => {
                let sort_bytes = key.canonical_sort_bytes().map_err(|err| ConflictError {
                    error: RedbStorageError::StorageDeclaration(Box::new(err)),
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })?;
                if let StorageTableRecordView::CiphertextHolding(ct) = record {
                    batch_holding = merge_holding(batch_holding, ct.holding_kind);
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
                let sort_bytes = key.canonical_sort_bytes().map_err(|err| ConflictError {
                    error: RedbStorageError::StorageDeclaration(Box::new(err)),
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })?;
                let current = working_table.get(&sort_bytes).map(|e| &e.record);
                if current != expected_existing.as_ref() {
                    let observed_fact_kind = if current.is_some() {
                        ObservedSettlementFactKind::CounterpartyStateOccupied
                    } else {
                        ObservedSettlementFactKind::NoEffectObserved
                    };
                    return Err(ConflictError {
                        error: RedbStorageError::TableInvariant {
                            table_id,
                            violation: RedbTableInvariantViolation::CompareAndSwapConflict,
                        },
                        observed_fact_kind,
                    });
                }
                if let StorageTableRecordView::CiphertextHolding(ct) = replacement {
                    batch_holding = merge_holding(batch_holding, ct.holding_kind);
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
                let sort_bytes = key.canonical_sort_bytes().map_err(|err| ConflictError {
                    error: RedbStorageError::StorageDeclaration(Box::new(err)),
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })?;
                working_table.remove(&sort_bytes);
            }
        }
    }

    let retained_holding_kind = if table_id == StorageTableId::CiphertextIndex {
        match batch_holding {
            Some(merged) => Some(merged),
            None => {
                let mut table_holding = None;
                for entry in working_table.values() {
                    if let StorageTableRecordView::CiphertextHolding(ct) = &entry.record {
                        table_holding = merge_holding(table_holding, ct.holding_kind);
                    }
                }
                table_holding
            }
        }
    } else {
        None
    };
    let applied_operation_count = u16::try_from(tx_view.operations.len()).unwrap_or(1_u16);
    Ok(StagedTxWork {
        table_schema,
        working_table,
        applied_operation_count,
        retained_holding_kind,
    })
}

pub(super) fn stage_cp_mutation(
    state: &RedbEngineState,
    member_decl: &StorageDeclaration,
    cp_form: StorageCheckpointForm,
    request_view: &StorageCheckpointRequestView,
    ticket_view: Option<SingleUseCheckpointTicketView>,
) -> Result<StagedCpWork, ConflictError> {
    let store_root = cp_form.store_root();
    let operation_kind = cp_form.operation_kind();
    let key = StorageCheckpointKey {
        store_root,
        checkpoint_id_bytes64: request_view.checkpoint_id_bytes64,
    };
    let verified_table_count = u16::try_from(request_view.table_schemas.len()).unwrap_or(1_u16);

    match cp_form {
        StorageCheckpointForm::CreateCheckpoint { schema_version, .. } => {
            if state.checkpoints.contains_key(&key) {
                return Err(ConflictError {
                    error: RedbStorageError::CheckpointPrecondition {
                        store_root,
                        operation_kind,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                });
            }
            let root_tables_snapshot = state
                .read_root_tables(store_root, member_decl.accepted_table_schemas())
                .map_err(|error| ConflictError {
                    error,
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })?;
            let state_digest_bytes64 = compute_state_digest(
                store_root,
                schema_version,
                &request_view.table_schemas,
                &root_tables_snapshot,
            );
            Ok(StagedCpWork::InsertCheckpoint {
                key,
                record: StoredCheckpointRecord::ConsistentSnapshot {
                    schema_version,
                    verified_table_count,
                    state_digest_bytes64,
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
            if state.checkpoints.contains_key(&key) {
                return Err(ConflictError {
                    error: RedbStorageError::CheckpointPrecondition {
                        store_root,
                        operation_kind,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                });
            }
            let Some(tv) = ticket_view else {
                return Err(ConflictError {
                    error: RedbStorageError::CheckpointPrecondition {
                        store_root,
                        operation_kind,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                });
            };
            let root_tables_snapshot = state
                .read_root_tables(store_root, member_decl.accepted_table_schemas())
                .map_err(|error| ConflictError {
                    error,
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                })?;
            let state_digest_bytes64 = compute_state_digest(
                store_root,
                source_version,
                &request_view.table_schemas,
                &root_tables_snapshot,
            );
            Ok(StagedCpWork::InsertCheckpoint {
                key,
                record: StoredCheckpointRecord::Migration {
                    source_version,
                    target_version,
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
                return Err(ConflictError {
                    error: RedbStorageError::CheckpointPrecondition {
                        store_root,
                        operation_kind,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                });
            };
            match state.checkpoints.get(&key) {
                Some(StoredCheckpointRecord::Migration {
                    source_version: prep_src,
                    target_version: prep_tgt,
                    state_digest_bytes64: prep_digest,
                    migration_target_commitment,
                    prepare_presence_nonce,
                    committed: false,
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
                    Ok(StagedCpWork::CommitMigration {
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
                ) => Err(ConflictError {
                    error: RedbStorageError::CheckpointPrecondition {
                        store_root,
                        operation_kind,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
                }),
                None => Err(ConflictError {
                    error: RedbStorageError::CheckpointPrecondition {
                        store_root,
                        operation_kind,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                }),
            }
        }
        StorageCheckpointForm::RollbackCheckpoint { target_version, .. } => {
            match state.checkpoints.get(&key) {
                Some(StoredCheckpointRecord::ConsistentSnapshot {
                    schema_version: actual_version,
                    state_digest_bytes64,
                    root_tables_snapshot,
                    ..
                }) if *actual_version == target_version => Ok(StagedCpWork::RestoreRoot {
                    store_root,
                    target_version,
                    root_tables_snapshot: root_tables_snapshot.clone(),
                    verified_table_count,
                    state_digest_bytes64: *state_digest_bytes64,
                }),
                Some(
                    StoredCheckpointRecord::ConsistentSnapshot { .. }
                    | StoredCheckpointRecord::Migration { .. },
                )
                | None => Err(ConflictError {
                    error: RedbStorageError::CheckpointPrecondition {
                        store_root,
                        operation_kind,
                    },
                    observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                }),
            }
        }
        StorageCheckpointForm::VerifyCheckpoint { .. } => Err(ConflictError {
            error: RedbStorageError::CheckpointPrecondition {
                store_root,
                operation_kind,
            },
            observed_fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        }),
    }
}
