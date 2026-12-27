//! Lock-scoped `redb` mutation preparation, lock-free async filesystem persistence, and atomic
//! `redb::WriteTransaction` settlement for [`super::RedbStorageAdapter`] (`XA-03@v2`, `XA-04@v4`, `SW-05@v2`, `ST-02`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, InputFingerprint, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use storage_port::declaration::{
    StorageCheckpointForm, StorageCheckpointResponseConstructorParams,
    StorageCheckpointResponseProduct, StorageCheckpointResponseView, StorageCheckpointResultForm,
    StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionResponseConstructorParams, StorageTransactionResponseProduct,
    StorageTransactionResponseView, StorageTransactionResultForm,
};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, StorageError, StorageFailedOperationForm,
    StorageUnconsumedInputs,
};
use storage_port::port::StorageOutput;

use crate::error::{RedbStorageError, RedbTableInvariantViolation};

use super::engine_backend::{IdempotencyRecord, RedbEngineState, StoredCheckpointRecord};
use super::fs_persist::{DurableSnapshotTicket, persist_durable_snapshot_via_filesystem};
use super::interface::REDB_STORAGE_TRACING_TARGET;
use super::invoke_events::{emit_ok_outcome_event, lift_member_error_with_event};
use super::invoke_read::{
    CallMeta, IdempotencyLookupOutcome, check_existing_idempotency, commit_single_use_inputs,
    execute_read_snapshot, execute_verify_checkpoint,
};
use super::invoke_stage::{
    StagedCpWork, StagedTxWork, compute_tx_digest, stage_cp_mutation, stage_tx_operations,
    update_fencing_high_water,
};
use super::invoke_validate::{
    ValidatedFreshCall, ValidatedInvokeIntake, ValidatedMutation, ValidatedResumeCall,
};
use super::storage_adapter::RedbStorageAdapter;

enum PreparedCommitWork {
    Transaction(StagedTxWork),
    Checkpoint(Box<StagedCpWork>),
}

struct ReadyForFilesystemPersist {
    operation_form: StorageFailedOperationForm,
    effective_fp: InputFingerprint,
    committed_at_unix_millis: u64,
    output: StorageOutput,
    work: PreparedCommitWork,
    fs_ticket: DurableSnapshotTicket,
    unconsumed_inputs: StorageUnconsumedInputs,
}

enum PrePersistOutcome {
    Done(Box<Result<StorageOutput, Box<StorageError>>>),
    Persist(Box<ReadyForFilesystemPersist>),
}

impl RedbStorageAdapter {
    fn prepare_mutating_fresh(
        &self,
        state: &mut RedbEngineState,
        meta: &CallMeta,
        fresh: ValidatedFreshCall,
    ) -> PrePersistOutcome {
        match &fresh.mutation {
            ValidatedMutation::Transaction {
                form: StorageTransactionForm::ReadSnapshot { table_schema },
                view,
            } => {
                return PrePersistOutcome::Done(Box::new(execute_read_snapshot(
                    state,
                    meta,
                    *table_schema,
                    &view.operations,
                )));
            }
            ValidatedMutation::Checkpoint {
                form:
                    StorageCheckpointForm::VerifyCheckpoint {
                        store_root,
                        schema_version,
                    },
                request_view,
                ..
            } => {
                return PrePersistOutcome::Done(Box::new(execute_verify_checkpoint(
                    state,
                    meta,
                    *store_root,
                    *schema_version,
                    request_view,
                )));
            }
            ValidatedMutation::Transaction {
                form:
                    StorageTransactionForm::AtomicWrite { .. }
                    | StorageTransactionForm::LeaseFencedAtomicWrite { .. },
                ..
            }
            | ValidatedMutation::Checkpoint {
                form:
                    StorageCheckpointForm::CreateCheckpoint { .. }
                    | StorageCheckpointForm::PrepareMigration { .. }
                    | StorageCheckpointForm::CommitMigration { .. }
                    | StorageCheckpointForm::RollbackCheckpoint { .. },
                ..
            } => {}
        }

        let (operation_form, inner_fp, store_root, floor_hint) = match &fresh.mutation {
            ValidatedMutation::Transaction { form, view } => {
                let fp = match view.fencing {
                    StorageTransactionFencingView::ReadOnly => None,
                    StorageTransactionFencingView::StageIdempotent {
                        input_fingerprint, ..
                    }
                    | StorageTransactionFencingView::LeaseFenced {
                        input_fingerprint, ..
                    } => Some(input_fingerprint),
                };
                (
                    StorageFailedOperationForm::Transaction(*form),
                    fp,
                    form.table_schema().store_root(),
                    meta.idempotency_key.issued_at_unix_millis(),
                )
            }
            ValidatedMutation::Checkpoint {
                form, request_view, ..
            } => (
                StorageFailedOperationForm::Checkpoint(*form),
                Some(request_view.input_fingerprint),
                form.store_root(),
                request_view.requested_at_unix_millis,
            ),
        };

        let unconsumed_inputs = match check_existing_idempotency(
            state,
            meta,
            operation_form,
            fresh.unconsumed_inputs,
        ) {
            IdempotencyLookupOutcome::Proceed(inputs) => inputs,
            IdempotencyLookupOutcome::Resolved(resolved) => {
                return PrePersistOutcome::Done(resolved);
            }
        };

        let Some(effective_fp) = meta.input_fingerprint.or(inner_fp) else {
            return PrePersistOutcome::Done(Box::new(Err(lift_member_error_with_event(
                RedbStorageError::StoreRootOutOfScope { store_root },
                meta.failure_scope,
                meta.idempotency_key,
                meta.fencing_token,
                unconsumed_inputs,
            ))));
        };

        if let (Some(presented), Some(floor)) = (meta.fencing_token, state.highest_fencing_token) {
            match presented.compare_to_grant(floor) {
                FencingTokenComparison::Superseded | FencingTokenComparison::Current => {
                    tracing::warn!(
                        target: REDB_STORAGE_TRACING_TARGET,
                        store_root = store_root.name(),
                        "redb_storage_stale_fencing_token_refused"
                    );
                    let err = match operation_form {
                        StorageFailedOperationForm::Transaction(tx_form) => {
                            RedbStorageError::TableInvariant {
                                table_id: tx_form.table_schema().table_id(),
                                violation: RedbTableInvariantViolation::CompareAndSwapConflict,
                            }
                        }
                        StorageFailedOperationForm::Checkpoint(cp_form) => {
                            RedbStorageError::CheckpointPrecondition {
                                store_root,
                                operation_kind: cp_form.operation_kind(),
                            }
                        }
                    };
                    return PrePersistOutcome::Done(Box::new(Err(lift_member_error_with_event(
                        err,
                        meta.failure_scope,
                        meta.idempotency_key,
                        meta.fencing_token,
                        unconsumed_inputs,
                    ))));
                }
                FencingTokenComparison::AheadOfGrant => {}
            }
        }

        let committed_at_unix_millis = state.advance_commit_timestamp(floor_hint);
        let (sequence, fs_fencing_token) = state.next_fs_persistence_ticket();
        let image_len = state.backing_image_len();

        let (work, output, state_digest_bytes64) = match &fresh.mutation {
            ValidatedMutation::Transaction { form, view } => {
                let staged = match stage_tx_operations(state, *form, view) {
                    Ok(s) => s,
                    Err(conflict) => {
                        if !matches!(conflict.error, RedbStorageError::Engine { .. }) {
                            state.idempotency_records.insert(
                                meta.idempotency_key,
                                IdempotencyRecord::ObservedFailure {
                                    operation_form,
                                    input_fingerprint: effective_fp,
                                    record_version: SettlementOutcomeRecordVersion::V1,
                                    authoritative_fencing_token: meta
                                        .fencing_token
                                        .unwrap_or_else(FencingToken::initial),
                                    settled_at_unix_millis: committed_at_unix_millis,
                                    observed_fact_kind: conflict.observed_fact_kind,
                                },
                            );
                        }
                        return PrePersistOutcome::Done(Box::new(Err(
                            lift_member_error_with_event(
                                conflict.error,
                                meta.failure_scope,
                                meta.idempotency_key,
                                meta.fencing_token,
                                unconsumed_inputs,
                            ),
                        )));
                    }
                };
                let digest = compute_tx_digest(
                    store_root,
                    sequence,
                    staged.table_schema,
                    &staged.working_table,
                );
                let authoritative_fencing_token = if form.requires_fencing_token() {
                    meta.fencing_token
                } else {
                    None
                };
                let product = match StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form: StorageTransactionResultForm::from_request_form(*form),
                        view: StorageTransactionResponseView::CommittedWrite {
                            applied_operation_count: staged.applied_operation_count,
                            committed_at_unix_millis,
                            authoritative_fencing_token,
                            retained_holding_kind: staged.retained_holding_kind,
                        },
                    },
                ) {
                    Ok(p) => p,
                    Err(decl_err) => {
                        return PrePersistOutcome::Done(Box::new(Err(
                            lift_member_error_with_event(
                                RedbStorageError::StorageDeclaration(Box::new(decl_err)),
                                meta.failure_scope,
                                meta.idempotency_key,
                                meta.fencing_token,
                                unconsumed_inputs,
                            ),
                        )));
                    }
                };
                (
                    PreparedCommitWork::Transaction(staged),
                    StorageOutput::Transaction(product),
                    digest,
                )
            }
            ValidatedMutation::Checkpoint {
                form,
                request_view,
                ticket_view,
            } => {
                let staged = match stage_cp_mutation(
                    state,
                    self.declaration.member_declaration(),
                    *form,
                    request_view,
                    *ticket_view,
                ) {
                    Ok(s) => s,
                    Err(conflict) => {
                        if !matches!(conflict.error, RedbStorageError::Engine { .. }) {
                            state.idempotency_records.insert(
                                meta.idempotency_key,
                                IdempotencyRecord::ObservedFailure {
                                    operation_form,
                                    input_fingerprint: effective_fp,
                                    record_version: SettlementOutcomeRecordVersion::V1,
                                    authoritative_fencing_token: meta
                                        .fencing_token
                                        .unwrap_or_else(FencingToken::initial),
                                    settled_at_unix_millis: committed_at_unix_millis,
                                    observed_fact_kind: conflict.observed_fact_kind,
                                },
                            );
                        }
                        return PrePersistOutcome::Done(Box::new(Err(
                            lift_member_error_with_event(
                                conflict.error,
                                meta.failure_scope,
                                meta.idempotency_key,
                                meta.fencing_token,
                                unconsumed_inputs,
                            ),
                        )));
                    }
                };
                let (verified_table_count, digest) = match &staged {
                    StagedCpWork::InsertCheckpoint {
                        verified_table_count,
                        state_digest_bytes64,
                        ..
                    }
                    | StagedCpWork::CommitMigration {
                        verified_table_count,
                        state_digest_bytes64,
                        ..
                    }
                    | StagedCpWork::RestoreRoot {
                        verified_table_count,
                        state_digest_bytes64,
                        ..
                    } => (*verified_table_count, *state_digest_bytes64),
                };
                let product = match StorageCheckpointResponseProduct::try_new(
                    StorageCheckpointResponseConstructorParams {
                        form: StorageCheckpointResultForm::from_request_form(*form),
                        view: StorageCheckpointResponseView {
                            checkpoint_id_bytes64: request_view.checkpoint_id_bytes64,
                            completed_at_unix_millis: committed_at_unix_millis,
                            authoritative_fencing_token: meta
                                .fencing_token
                                .or(request_view.fencing_token),
                            verified_table_count,
                            state_digest_bytes64: digest,
                        },
                    },
                ) {
                    Ok(p) => p,
                    Err(decl_err) => {
                        return PrePersistOutcome::Done(Box::new(Err(
                            lift_member_error_with_event(
                                RedbStorageError::StorageDeclaration(Box::new(decl_err)),
                                meta.failure_scope,
                                meta.idempotency_key,
                                meta.fencing_token,
                                unconsumed_inputs,
                            ),
                        )));
                    }
                };
                (
                    PreparedCommitWork::Checkpoint(Box::new(staged)),
                    StorageOutput::Checkpoint(product),
                    digest,
                )
            }
        };

        PrePersistOutcome::Persist(Box::new(ReadyForFilesystemPersist {
            operation_form,
            effective_fp,
            committed_at_unix_millis,
            output,
            work,
            fs_ticket: DurableSnapshotTicket {
                store_root,
                sequence,
                fencing_token: fs_fencing_token,
                committed_at_unix_millis,
                image_len,
                state_digest_bytes64,
                call_deadline_millis: self.declaration.call_deadline_millis(),
            },
            unconsumed_inputs,
        }))
    }

    pub(super) async fn execute_validated_invoke(
        &self,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
        input_fingerprint: Option<InputFingerprint>,
        intake: ValidatedInvokeIntake,
    ) -> Result<StorageOutput, Box<StorageError>> {
        match intake {
            ValidatedInvokeIntake::Resume(ValidatedResumeCall {
                operation_form,
                failure_scope,
            }) => {
                let meta = CallMeta {
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    failure_scope,
                };
                let guard = self.lock_engine();
                match check_existing_idempotency(
                    &guard,
                    &meta,
                    operation_form,
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                ) {
                    IdempotencyLookupOutcome::Resolved(resolved) => *resolved,
                    IdempotencyLookupOutcome::Proceed(unconsumed) => {
                        let err = match operation_form {
                            StorageFailedOperationForm::Transaction(tx_form) => {
                                RedbStorageError::TableInvariant {
                                    table_id: tx_form.table_schema().table_id(),
                                    violation: RedbTableInvariantViolation::KeyEncodingMalformed,
                                }
                            }
                            StorageFailedOperationForm::Checkpoint(cp_form) => {
                                RedbStorageError::CheckpointPrecondition {
                                    store_root: cp_form.store_root(),
                                    operation_kind: cp_form.operation_kind(),
                                }
                            }
                        };
                        Err(lift_member_error_with_event(
                            err,
                            failure_scope,
                            idempotency_key,
                            fencing_token,
                            unconsumed,
                        ))
                    }
                }
            }
            ValidatedInvokeIntake::Fresh(fresh) => {
                let meta = CallMeta {
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    failure_scope: fresh.failure_scope,
                };
                let prepared = {
                    let mut guard = self.lock_engine();
                    match self.prepare_mutating_fresh(&mut guard, &meta, *fresh) {
                        PrePersistOutcome::Done(result) => return *result,
                        PrePersistOutcome::Persist(ready) => ready,
                    }
                };

                let store_root = prepared.fs_ticket.store_root;
                let Some(binding) = self.filesystem_bindings.get(&store_root) else {
                    return Err(lift_member_error_with_event(
                        RedbStorageError::StoreRootOutOfScope { store_root },
                        meta.failure_scope,
                        meta.idempotency_key,
                        meta.fencing_token,
                        prepared.unconsumed_inputs,
                    ));
                };

                if let Err(fs_member_err) =
                    persist_durable_snapshot_via_filesystem(binding, prepared.fs_ticket).await
                {
                    let recovery_inputs = if fs_member_err
                        .disposition()
                        .admits_unconsumed_single_use_recovery()
                    {
                        prepared.unconsumed_inputs
                    } else {
                        let _ = commit_single_use_inputs(prepared.unconsumed_inputs);
                        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)
                    };
                    return Err(lift_member_error_with_event(
                        fs_member_err,
                        meta.failure_scope,
                        meta.idempotency_key,
                        meta.fencing_token,
                        recovery_inputs,
                    ));
                }

                {
                    let mut guard = self.lock_engine();
                    if let Err(err) = commit_single_use_inputs(prepared.unconsumed_inputs) {
                        return Err(lift_member_error_with_event(
                            err,
                            meta.failure_scope,
                            meta.idempotency_key,
                            meta.fencing_token,
                            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                        ));
                    }

                    let commit_res = match prepared.work {
                        PreparedCommitWork::Transaction(staged) => {
                            guard.commit_table_rows(staged.table_schema, &staged.working_table)
                        }
                        PreparedCommitWork::Checkpoint(cp_work) => match *cp_work {
                            StagedCpWork::InsertCheckpoint { key, record, .. } => {
                                guard.checkpoints.insert(key, record);
                                Ok(())
                            }
                            StagedCpWork::CommitMigration {
                                key,
                                store_root,
                                target_version,
                                ..
                            } => {
                                if let Some(StoredCheckpointRecord::Migration {
                                    committed, ..
                                }) = guard.checkpoints.get_mut(&key)
                                {
                                    *committed = true;
                                }
                                guard
                                    .active_schema_versions
                                    .insert(store_root, target_version);
                                Ok(())
                            }
                            StagedCpWork::RestoreRoot {
                                store_root,
                                target_version,
                                root_tables_snapshot,
                                ..
                            } => {
                                let res = guard.restore_root_tables(
                                    store_root,
                                    self.declaration
                                        .member_declaration()
                                        .accepted_table_schemas(),
                                    &root_tables_snapshot,
                                );
                                if res.is_ok() {
                                    guard
                                        .active_schema_versions
                                        .insert(store_root, target_version);
                                }
                                res
                            }
                        },
                    };
                    if let Err(engine_err) = commit_res {
                        return Err(lift_member_error_with_event(
                            engine_err,
                            meta.failure_scope,
                            meta.idempotency_key,
                            meta.fencing_token,
                            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                        ));
                    }

                    guard.next_commit_unix_millis = guard
                        .next_commit_unix_millis
                        .max(prepared.committed_at_unix_millis);
                    if let Some(presented) = meta.fencing_token {
                        update_fencing_high_water(&mut guard.highest_fencing_token, presented);
                    }
                    guard.idempotency_records.insert(
                        meta.idempotency_key,
                        IdempotencyRecord::SettledOutput {
                            operation_form: prepared.operation_form,
                            input_fingerprint: prepared.effective_fp,
                            output: prepared.output.clone(),
                        },
                    );
                }

                emit_ok_outcome_event(&prepared.output);
                Ok(prepared.output)
            }
        }
    }
}
