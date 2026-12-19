//! Transaction and checkpoint execution legs for [`super::test_support_port::ContractTestStoragePort`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};

use crate::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointRequestParams,
    DecodeStorageTransactionRequestParams, MAX_SNAPSHOT_RETURNED_RECORDS, STORAGE_BYTES64_WIDTH,
    StorageCheckpointForm, StorageCheckpointInvocationInputs,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseView, StorageCheckpointResultForm, StorageCrossSlotRelation,
    StorageHoldingKind, StorageInputSlot, StorageKeyedRecordEntryView, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableId, StorageTableOperationView,
    StorageTableRecordView, StorageTransactionFencingView,
    StorageTransactionResponseConstructorParams, StorageTransactionResponseProduct,
    StorageTransactionResponseView, StorageTransactionResultForm,
};
use crate::error::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    StorageSingleUseInput, StorageUnconsumedInputs,
};
use crate::port::{StorageOutput, StoragePortParams, StorageTransactionInvocationInputs};

use super::test_support_port::{
    CheckpointRootKey, ContractTestStoragePort, HarnessFaultMode, HarnessOutcome,
    HarnessStoreState, PreparedMigrationState, SettledIdempotencyRecord, StoredTableRow,
};

impl ContractTestStoragePort {
    pub(super) fn execute_fresh_transaction(
        &self,
        guard: &mut HarnessStoreState,
        params: StoragePortParams,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
        input_fingerprint: Option<InputFingerprint>,
        tx_inputs: StorageTransactionInvocationInputs,
    ) -> HarnessOutcome {
        let tx_form = tx_inputs.request().form();
        let Ok(decoded) =
            tx_inputs
                .request()
                .decode_receipt(DecodeStorageTransactionRequestParams {
                    accepted_form: tx_form,
                })
        else {
            return self.build_decode_refusal_outcome(
                StorageInputSlot::TransactionRequestSlot,
                tx_inputs.into_unconsumed_inputs(),
            );
        };

        let max_batch = match params.plan_params.operation_plan() {
            StorageStageOperationPlan::Transaction {
                max_batch_operations,
                ..
            } => usize::from(max_batch_operations),
            StorageStageOperationPlan::Checkpoint { .. } => {
                usize::from(self.declaration.max_operations_per_transaction())
            }
        };
        if self.fault_mode != HarnessFaultMode::IgnoreBatchCeiling
            && decoded.view.operations.len() > max_batch
        {
            return self.build_refusal_outcome(
                StorageInputSlot::TransactionRequestSlot,
                tx_inputs.into_unconsumed_inputs(),
            );
        }

        let fencing_coherent = match decoded.view.fencing {
            StorageTransactionFencingView::ReadOnly => {
                fencing_token.is_none() && input_fingerprint.is_none()
            }
            StorageTransactionFencingView::StageIdempotent {
                idempotency_key: inner_key,
                input_fingerprint: inner_fp,
            } => {
                inner_key == idempotency_key
                    && fencing_token.is_none()
                    && input_fingerprint == Some(inner_fp)
            }
            StorageTransactionFencingView::LeaseFenced {
                idempotency_key: inner_key,
                fencing_token: inner_tok,
                input_fingerprint: inner_fp,
            } => {
                inner_key == idempotency_key
                    && fencing_token == Some(inner_tok)
                    && input_fingerprint == Some(inner_fp)
            }
        };
        if !fencing_coherent {
            return self.build_refusal_outcome(
                StorageInputSlot::TransactionRequestSlot,
                tx_inputs.into_unconsumed_inputs(),
            );
        }

        if self.fault_mode != HarnessFaultMode::AllowReadSnapshotAttachment
            && !tx_form.mode().mutates_state()
            && tx_inputs.has_attached_single_use_inputs()
        {
            return self.build_refusal_outcome(
                StorageInputSlot::TransactionRequestSlot,
                tx_inputs.into_unconsumed_inputs(),
            );
        }

        if self.fault_mode != HarnessFaultMode::AllowSecretBearingAttachment
            && self
                .declaration
                .cross_slot_relations()
                .contains(&StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence)
            && tx_inputs
                .attached_single_use_inputs()
                .iter()
                .any(|input| StorageSingleUseInput::secret_form(input).is_some())
        {
            return self.build_refusal_outcome(
                StorageInputSlot::TransactionRequestSlot,
                tx_inputs.into_unconsumed_inputs(),
            );
        }

        if tx_form.mode().mutates_state()
            && let Some(settled_rec) = guard.settled.get(&idempotency_key)
        {
            if settled_rec.fingerprint != input_fingerprint {
                return self.build_refusal_outcome(
                    StorageInputSlot::TransactionRequestSlot,
                    tx_inputs.into_unconsumed_inputs(),
                );
            }
            return HarnessOutcome::Output(self.maybe_corrupt_replay(settled_rec.output.clone()));
        }

        let schema = tx_form.table_schema();
        let mut staged_rows = guard.tables.get(&schema).cloned().unwrap_or_default();
        let mut snapshot_records = Vec::new();
        let mut retained_holding_kind = None;

        for op in &decoded.view.operations {
            match op {
                StorageTableOperationView::GetByKey { key } => {
                    let Ok(sort_bytes) = key.canonical_sort_bytes() else {
                        return self.build_refusal_outcome(
                            StorageInputSlot::TransactionRequestSlot,
                            tx_inputs.into_unconsumed_inputs(),
                        );
                    };
                    if let Some(row) = staged_rows.get(&sort_bytes) {
                        snapshot_records.push(StorageKeyedRecordEntryView {
                            key: row.key.clone(),
                            record: row.record.clone(),
                        });
                    }
                }
                StorageTableOperationView::RangeScan {
                    start_key_inclusive,
                    end_key_inclusive,
                    max_records,
                } => {
                    let (Ok(start_bytes), Ok(end_bytes)) = (
                        start_key_inclusive.canonical_sort_bytes(),
                        end_key_inclusive.canonical_sort_bytes(),
                    ) else {
                        return self.build_refusal_outcome(
                            StorageInputSlot::TransactionRequestSlot,
                            tx_inputs.into_unconsumed_inputs(),
                        );
                    };
                    for (_, row) in staged_rows.range(start_bytes..=end_bytes) {
                        if snapshot_records.len() >= usize::from(*max_records) {
                            break;
                        }
                        snapshot_records.push(StorageKeyedRecordEntryView {
                            key: row.key.clone(),
                            record: row.record.clone(),
                        });
                    }
                }
                StorageTableOperationView::UpsertRecord { key, record } => {
                    let Ok(sort_bytes) = key.canonical_sort_bytes() else {
                        return self.build_refusal_outcome(
                            StorageInputSlot::TransactionRequestSlot,
                            tx_inputs.into_unconsumed_inputs(),
                        );
                    };
                    if let StorageTableRecordView::CiphertextHolding(ct) = record {
                        retained_holding_kind = Some(ct.holding_kind);
                    }
                    staged_rows.insert(
                        sort_bytes,
                        StoredTableRow {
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
                    let Ok(sort_bytes) = key.canonical_sort_bytes() else {
                        return self.build_refusal_outcome(
                            StorageInputSlot::TransactionRequestSlot,
                            tx_inputs.into_unconsumed_inputs(),
                        );
                    };
                    let current = staged_rows.get(&sort_bytes).map(|r| &r.record);
                    if current != expected_existing.as_ref() {
                        return self.build_refusal_outcome(
                            StorageInputSlot::TransactionRequestSlot,
                            tx_inputs.into_unconsumed_inputs(),
                        );
                    }
                    if let StorageTableRecordView::CiphertextHolding(ct) = replacement {
                        retained_holding_kind = Some(ct.holding_kind);
                    }
                    staged_rows.insert(
                        sort_bytes,
                        StoredTableRow {
                            key: key.clone(),
                            record: replacement.clone(),
                        },
                    );
                }
                StorageTableOperationView::DeleteByKey { key } => {
                    let Ok(sort_bytes) = key.canonical_sort_bytes() else {
                        return self.build_refusal_outcome(
                            StorageInputSlot::TransactionRequestSlot,
                            tx_inputs.into_unconsumed_inputs(),
                        );
                    };
                    staged_rows.remove(&sort_bytes);
                }
            }
        }

        if self.fault_mode == HarnessFaultMode::EmitCrossDomainTransactionOutput {
            let bogus = StorageCheckpointResponseProduct::try_new(
                StorageCheckpointResponseConstructorParams {
                    form: StorageCheckpointResultForm::CheckpointSnapshotReceipt {
                        store_root: StorageRootIdentifier::JobStore,
                        schema_version: StorageSchemaVersion::V1,
                    },
                    view: StorageCheckpointResponseView {
                        checkpoint_id_bytes64: [0x55_u8; STORAGE_BYTES64_WIDTH],
                        completed_at_unix_millis: 1_700_000_000_000,
                        authoritative_fencing_token: None,
                        verified_table_count: 1,
                        state_digest_bytes64: [0x66_u8; STORAGE_BYTES64_WIDTH],
                    },
                },
            )
            .expect("cross-domain bogus checkpoint response constructs cleanly");
            return HarnessOutcome::Output(StorageOutput::Checkpoint(bogus));
        }

        let result_form = StorageTransactionResultForm::from_request_form(tx_form);
        let response_view = match result_form {
            StorageTransactionResultForm::SnapshotRecords { .. } => {
                snapshot_records.sort_by(|lhs, rhs| {
                    let lb = lhs.key.canonical_sort_bytes().unwrap_or_default();
                    let rb = rhs.key.canonical_sort_bytes().unwrap_or_default();
                    lb.cmp(&rb)
                });
                snapshot_records.dedup_by(|lhs, rhs| lhs.key == rhs.key);
                snapshot_records.truncate(MAX_SNAPSHOT_RETURNED_RECORDS);
                StorageTransactionResponseView::SnapshotRecords {
                    records: snapshot_records,
                }
            }
            StorageTransactionResultForm::CommittedWriteReceipt {
                table_schema,
                fenced,
            } => {
                let op_count = u16::try_from(decoded.view.operations.len()).unwrap_or(1_u16);
                let holding = if table_schema.table_id() == StorageTableId::CiphertextIndex {
                    Some(retained_holding_kind.unwrap_or(StorageHoldingKind::Obligated))
                } else {
                    None
                };
                StorageTransactionResponseView::CommittedWrite {
                    applied_operation_count: op_count,
                    committed_at_unix_millis: idempotency_key.issued_at_unix_millis(),
                    authoritative_fencing_token: if fenced { fencing_token } else { None },
                    retained_holding_kind: holding,
                }
            }
        };

        let product = StorageTransactionResponseProduct::try_new(
            StorageTransactionResponseConstructorParams {
                form: result_form,
                view: response_view,
            },
        )
        .expect("harness transaction response product encodes cleanly");
        let output = StorageOutput::Transaction(product);

        if tx_form.mode().mutates_state() {
            guard.tables.insert(schema, staged_rows);
            if let Some(tok) = fencing_token {
                guard.highest_fencing_sequence = guard.highest_fencing_sequence.max(tok.sequence());
            }
            guard.settled.insert(
                idempotency_key,
                SettledIdempotencyRecord {
                    fingerprint: input_fingerprint,
                    output: output.clone(),
                },
            );
        }
        HarnessOutcome::Output(output)
    }

    pub(super) fn execute_fresh_checkpoint(
        &self,
        guard: &mut HarnessStoreState,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
        input_fingerprint: Option<InputFingerprint>,
        cp_inputs: StorageCheckpointInvocationInputs,
    ) -> HarnessOutcome {
        let cp_form = cp_inputs.request.form();
        let Ok(decoded_req) =
            cp_inputs
                .request
                .decode_receipt(DecodeStorageCheckpointRequestParams {
                    accepted_form: cp_form,
                })
        else {
            return self.build_decode_refusal_outcome(
                StorageInputSlot::CheckpointRequestSlot,
                StorageUnconsumedInputs::from_checkpoint_ticket(
                    CheckpointTicketUnconsumedInputParams {
                        migration_ticket: cp_inputs.migration_ticket,
                    },
                ),
            );
        };

        let maybe_ticket_view = if cp_form.requires_single_use_ticket() {
            let Some(ref ticket) = cp_inputs.migration_ticket else {
                return self.build_refusal_outcome(
                    StorageInputSlot::MigrationTicketSlot,
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                );
            };
            let Ok(view) = ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                accepted_form: cp_form,
            }) else {
                return self.build_decode_refusal_outcome(
                    StorageInputSlot::MigrationTicketSlot,
                    StorageUnconsumedInputs::from_checkpoint_ticket(
                        CheckpointTicketUnconsumedInputParams {
                            migration_ticket: cp_inputs.migration_ticket,
                        },
                    ),
                );
            };
            Some(view)
        } else if cp_inputs.migration_ticket.is_some() {
            return self.build_refusal_outcome(
                StorageInputSlot::MigrationTicketSlot,
                StorageUnconsumedInputs::from_checkpoint_ticket(
                    CheckpointTicketUnconsumedInputParams {
                        migration_ticket: cp_inputs.migration_ticket,
                    },
                ),
            );
        } else {
            None
        };

        if decoded_req.view.idempotency_key != idempotency_key
            || decoded_req.view.fencing_token != fencing_token
            || input_fingerprint != Some(decoded_req.view.input_fingerprint)
            || decoded_req
                .view
                .table_schemas
                .iter()
                .any(|s| !self.declaration.accepted_table_schemas().contains(s))
        {
            return self.build_refusal_outcome(
                StorageInputSlot::CheckpointRequestSlot,
                StorageUnconsumedInputs::from_checkpoint_ticket(
                    CheckpointTicketUnconsumedInputParams {
                        migration_ticket: cp_inputs.migration_ticket,
                    },
                ),
            );
        }

        if cp_form.mutates_state()
            && let Some(settled_rec) = guard.settled.get(&idempotency_key)
        {
            if settled_rec.fingerprint != input_fingerprint {
                return self.build_refusal_outcome(
                    StorageInputSlot::CheckpointRequestSlot,
                    StorageUnconsumedInputs::from_checkpoint_ticket(
                        CheckpointTicketUnconsumedInputParams {
                            migration_ticket: cp_inputs.migration_ticket,
                        },
                    ),
                );
            }
            return HarnessOutcome::Output(self.maybe_corrupt_replay(settled_rec.output.clone()));
        }

        let cp_key = CheckpointRootKey {
            store_root: cp_form.store_root(),
            checkpoint_id: decoded_req.view.checkpoint_id_bytes64,
        };
        match cp_form {
            StorageCheckpointForm::CreateCheckpoint { schema_version, .. } => {
                guard.checkpoints.insert(cp_key, schema_version);
            }
            StorageCheckpointForm::VerifyCheckpoint { schema_version, .. } => {
                if guard.checkpoints.get(&cp_key) != Some(&schema_version) {
                    return self.build_refusal_outcome(
                        StorageInputSlot::CheckpointRequestSlot,
                        StorageUnconsumedInputs::from_checkpoint_ticket(
                            CheckpointTicketUnconsumedInputParams {
                                migration_ticket: cp_inputs.migration_ticket,
                            },
                        ),
                    );
                }
            }
            StorageCheckpointForm::PrepareMigration {
                source_version,
                target_version,
                ..
            } => {
                let ticket_view =
                    maybe_ticket_view.expect("PrepareMigration validated ticket_view");
                guard.prepared_migrations.insert(
                    cp_key,
                    PreparedMigrationState {
                        source_version,
                        target_version,
                        commitment: ticket_view.migration_target_commitment,
                    },
                );
            }
            StorageCheckpointForm::CommitMigration {
                source_version,
                target_version,
                ..
            } => {
                let ticket_view = maybe_ticket_view.expect("CommitMigration validated ticket_view");
                let expected_entry = PreparedMigrationState {
                    source_version,
                    target_version,
                    commitment: ticket_view.migration_target_commitment,
                };
                if guard.prepared_migrations.get(&cp_key) != Some(&expected_entry) {
                    return self.build_refusal_outcome(
                        StorageInputSlot::CheckpointRequestSlot,
                        StorageUnconsumedInputs::from_checkpoint_ticket(
                            CheckpointTicketUnconsumedInputParams {
                                migration_ticket: cp_inputs.migration_ticket,
                            },
                        ),
                    );
                }
            }
            StorageCheckpointForm::RollbackCheckpoint { target_version, .. } => {
                if guard.checkpoints.get(&cp_key) != Some(&target_version) {
                    return self.build_refusal_outcome(
                        StorageInputSlot::CheckpointRequestSlot,
                        StorageUnconsumedInputs::from_checkpoint_ticket(
                            CheckpointTicketUnconsumedInputParams {
                                migration_ticket: cp_inputs.migration_ticket,
                            },
                        ),
                    );
                }
            }
        }

        let result_form = if self.fault_mode == HarnessFaultMode::EmitMismatchedCheckpointResultForm
        {
            StorageCheckpointResultForm::ALL
                .into_iter()
                .find(|candidate| {
                    *candidate != StorageCheckpointResultForm::from_request_form(cp_form)
                })
                .expect("at least one distinct StorageCheckpointResultForm exists")
        } else {
            StorageCheckpointResultForm::from_request_form(cp_form)
        };
        let verified_count = u16::try_from(decoded_req.view.table_schemas.len()).unwrap_or(1_u16);
        let product =
            StorageCheckpointResponseProduct::try_new(StorageCheckpointResponseConstructorParams {
                form: result_form,
                view: StorageCheckpointResponseView {
                    checkpoint_id_bytes64: decoded_req.view.checkpoint_id_bytes64,
                    completed_at_unix_millis: decoded_req.view.requested_at_unix_millis,
                    authoritative_fencing_token: fencing_token,
                    verified_table_count: verified_count,
                    state_digest_bytes64: [0xA7_u8; STORAGE_BYTES64_WIDTH],
                },
            })
            .expect("harness checkpoint response product encodes cleanly");
        let output = StorageOutput::Checkpoint(product);

        if cp_form.mutates_state() {
            if let Some(tok) = fencing_token {
                guard.highest_fencing_sequence = guard.highest_fencing_sequence.max(tok.sequence());
            }
            guard.settled.insert(
                idempotency_key,
                SettledIdempotencyRecord {
                    fingerprint: input_fingerprint,
                    output: output.clone(),
                },
            );
        }
        HarnessOutcome::Output(output)
    }
}
