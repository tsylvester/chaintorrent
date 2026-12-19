//! Staging conflict rollback, pre-commit crash simulation, post-custody ambiguous in-flight lease acquisition, and
//! atomic transaction/checkpoint commit settlement for [`super::InMemoryStoragePort`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, SettlementOutcomeRecordVersion,
};

use crate::declaration::{
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseView, StorageCheckpointResultForm, StorageTableSchemaForm,
    StorageTransactionResponseConstructorParams, StorageTransactionResponseProduct,
    StorageTransactionResponseView, StorageTransactionResultForm,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PostCustodyMemberStorageErrorParams, StorageError,
    StoragePostCustodyDisposition, StoragePreCustodyDisposition, StorageUnconsumedInputs,
};
use crate::port::StorageOutput;

use super::interface::{
    DomainConflictFailure, IdempotencyRecord, InternalFencingTokenMemberReturn,
    InternalPortExecReturn, MutatingCallContext, PreparedMutatingExecution, StagedCheckpointEffect,
    StagedCommitCandidate, StagedInFlightMutation, StorageSubstituteMemberError,
    StoredCheckpointRecord, SubstituteStoreState,
};
use super::substitute::InMemoryStoragePort;
use super::substitute_staging::{
    build_output_products_envelope, commit_all_single_use_inputs, stage_checkpoint_mutation,
    stage_transaction_operations,
};

fn resolve_in_flight_lease_token(
    presented: Option<FencingToken>,
    highest_floor: Option<FencingToken>,
) -> InternalFencingTokenMemberReturn {
    match presented {
        Some(token) => Ok(token),
        None => match highest_floor {
            None => Ok(FencingToken::initial()),
            Some(floor) => floor
                .advance()
                .map_err(StorageSubstituteMemberError::IdempotencyPrimitive),
        },
    }
}

fn update_fencing_high_water(current: &mut Option<FencingToken>, candidate: FencingToken) {
    *current = Some(match *current {
        Some(prev) => match candidate.compare_to_grant(prev) {
            FencingTokenComparison::Superseded | FencingTokenComparison::Current => prev,
            FencingTokenComparison::AheadOfGrant => candidate,
        },
        None => candidate,
    });
}

impl InMemoryStoragePort {
    fn record_conflict_and_fail(
        &self,
        guard: &mut SubstituteStoreState,
        call_ctx: MutatingCallContext,
        execution: PreparedMutatingExecution,
        conflict: DomainConflictFailure,
    ) -> InternalPortExecReturn {
        if self.declaration.performs_irreversible_effect() {
            let settled_at_unix_millis =
                guard.advance_commit_timestamp(call_ctx.idempotency_key.issued_at_unix_millis());
            let authoritative_fencing_token =
                call_ctx.fencing_token.unwrap_or_else(FencingToken::initial);
            guard.idempotency_records.insert(
                call_ctx.idempotency_key,
                IdempotencyRecord::ObservedFailure {
                    operation_form: execution.operation_form,
                    input_fingerprint: execution.effective_fp,
                    record_version: SettlementOutcomeRecordVersion::V1,
                    authoritative_fencing_token,
                    settled_at_unix_millis,
                    observed_fact_kind: conflict.observed_fact_kind,
                },
            );
        }
        Err(self.build_pre_custody_member_error(
            StoragePreCustodyDisposition::ValueRefusal,
            conflict.member_error,
            call_ctx.failure_scope,
            call_ctx.idempotency_key,
            call_ctx.fencing_token,
            execution.unconsumed_inputs,
        ))
    }

    pub(super) fn stage_and_settle_mutation(
        &self,
        guard: &mut SubstituteStoreState,
        call_ctx: MutatingCallContext,
        execution: PreparedMutatingExecution,
    ) -> InternalPortExecReturn {
        let candidate = match &execution.mutation {
            StagedInFlightMutation::Transaction { form, view } => {
                match stage_transaction_operations(&guard.tables, *form, view) {
                    Ok(staged) => StagedCommitCandidate::Transaction {
                        form: *form,
                        staged,
                    },
                    Err(conflict) => {
                        return self.record_conflict_and_fail(guard, call_ctx, execution, conflict);
                    }
                }
            }
            StagedInFlightMutation::Checkpoint {
                form,
                request_view,
                ticket_view,
            } => match stage_checkpoint_mutation(guard, *form, request_view, *ticket_view) {
                Ok(effect) => StagedCommitCandidate::Checkpoint {
                    checkpoint_id_bytes64: request_view.checkpoint_id_bytes64,
                    requested_at_unix_millis: request_view.requested_at_unix_millis,
                    request_fencing_token: request_view.fencing_token,
                    result_form: StorageCheckpointResultForm::from_request_form(*form),
                    effect: Box::new(effect),
                },
                Err(conflict) => {
                    return self.record_conflict_and_fail(guard, call_ctx, execution, conflict);
                }
            },
        };

        if guard.remaining_crashes_before_commit >= 1 {
            guard.remaining_crashes_before_commit =
                guard.remaining_crashes_before_commit.saturating_sub(1);
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::PreEffectFailure,
                StorageSubstituteMemberError::SimulatedCrashBeforeCommit {
                    operation_form: execution.operation_form,
                },
                call_ctx.failure_scope,
                call_ctx.idempotency_key,
                call_ctx.fencing_token,
                execution.unconsumed_inputs,
            ));
        }

        if self.declaration.performs_irreversible_effect()
            && guard.remaining_ambiguous_in_flight_crashes >= 1
        {
            let active_lease_token = match resolve_in_flight_lease_token(
                call_ctx.fencing_token,
                guard.highest_fencing_token,
            ) {
                Ok(token) => token,
                Err(member_err) => {
                    return Err(self.build_pre_custody_member_error(
                        StoragePreCustodyDisposition::PreEffectFailure,
                        member_err,
                        call_ctx.failure_scope,
                        call_ctx.idempotency_key,
                        call_ctx.fencing_token,
                        execution.unconsumed_inputs,
                    ));
                }
            };
            if let Err(member_err) = commit_all_single_use_inputs(execution.unconsumed_inputs) {
                return Err(self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::PreEffectFailure,
                    member_err,
                    call_ctx.failure_scope,
                    call_ctx.idempotency_key,
                    call_ctx.fencing_token,
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                ));
            }
            update_fencing_high_water(&mut guard.highest_fencing_token, active_lease_token);
            guard.idempotency_records.insert(
                call_ctx.idempotency_key,
                IdempotencyRecord::InFlightLease {
                    operation_form: execution.operation_form,
                    input_fingerprint: execution.effective_fp,
                    active_lease_token,
                    staged_mutation: Some(Box::new(execution.mutation)),
                },
            );
            guard.remaining_ambiguous_in_flight_crashes = guard
                .remaining_ambiguous_in_flight_crashes
                .saturating_sub(1);
            return Err(Box::new(StorageError::from_post_custody_member(
                PostCustodyMemberStorageErrorParams {
                    disposition: StoragePostCustodyDisposition::AmbiguousInFlightFailure,
                    member_id: self.declaration.member_id(),
                    source: Box::new(
                        StorageSubstituteMemberError::SimulatedAmbiguousInFlightCrash {
                            operation_form: execution.operation_form,
                        },
                    ),
                    context: Some(Self::build_failure_context(
                        call_ctx.failure_scope,
                        call_ctx.idempotency_key,
                        call_ctx.fencing_token,
                    )),
                },
            )));
        }

        let floor_hint = match &candidate {
            StagedCommitCandidate::Transaction { .. } => {
                call_ctx.idempotency_key.issued_at_unix_millis()
            }
            StagedCommitCandidate::Checkpoint {
                requested_at_unix_millis,
                ..
            } => *requested_at_unix_millis,
        };
        let committed_at_unix_millis = guard
            .next_commit_unix_millis
            .saturating_add(1)
            .max(floor_hint)
            .max(crate::declaration::MIN_STORAGE_UNIX_MILLIS);

        let (output, slot_summary_bytes) = match &candidate {
            StagedCommitCandidate::Transaction { form, staged } => {
                let result_form = StorageTransactionResultForm::from_request_form(*form);
                let authoritative_fencing_token = if form.requires_fencing_token() {
                    call_ctx.fencing_token
                } else {
                    None
                };
                let product = match StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form: result_form,
                        view: StorageTransactionResponseView::CommittedWrite {
                            applied_operation_count: staged.applied_operation_count,
                            committed_at_unix_millis,
                            authoritative_fencing_token,
                            retained_holding_kind: staged.retained_holding_kind,
                        },
                    },
                ) {
                    Ok(product) => product,
                    Err(decl_err) => {
                        return Err(self.build_pre_custody_member_error(
                            StoragePreCustodyDisposition::PreEffectFailure,
                            StorageSubstituteMemberError::Declaration(decl_err),
                            call_ctx.failure_scope,
                            call_ctx.idempotency_key,
                            call_ctx.fencing_token,
                            execution.unconsumed_inputs,
                        ));
                    }
                };
                let mut summary = Vec::with_capacity(12);
                summary.push(1_u8);
                summary.push(result_form.wire_code());
                summary.extend_from_slice(&staged.applied_operation_count.to_be_bytes());
                summary.extend_from_slice(&committed_at_unix_millis.to_be_bytes());
                (StorageOutput::Transaction(product), summary)
            }
            StagedCommitCandidate::Checkpoint {
                checkpoint_id_bytes64,
                request_fencing_token,
                result_form,
                effect,
                ..
            } => {
                let (verified_table_count, state_digest_bytes64) = match effect.as_ref() {
                    StagedCheckpointEffect::InsertCheckpoint {
                        verified_table_count,
                        state_digest_bytes64,
                        ..
                    }
                    | StagedCheckpointEffect::CommitMigration {
                        verified_table_count,
                        state_digest_bytes64,
                        ..
                    }
                    | StagedCheckpointEffect::RestoreRoot {
                        verified_table_count,
                        state_digest_bytes64,
                        ..
                    } => (*verified_table_count, *state_digest_bytes64),
                };
                let authoritative_fencing_token = call_ctx.fencing_token.or(*request_fencing_token);
                let product = match StorageCheckpointResponseProduct::try_new(
                    StorageCheckpointResponseConstructorParams {
                        form: *result_form,
                        view: StorageCheckpointResponseView {
                            checkpoint_id_bytes64: *checkpoint_id_bytes64,
                            completed_at_unix_millis: committed_at_unix_millis,
                            authoritative_fencing_token,
                            verified_table_count,
                            state_digest_bytes64,
                        },
                    },
                ) {
                    Ok(product) => product,
                    Err(decl_err) => {
                        return Err(self.build_pre_custody_member_error(
                            StoragePreCustodyDisposition::PreEffectFailure,
                            StorageSubstituteMemberError::Declaration(decl_err),
                            call_ctx.failure_scope,
                            call_ctx.idempotency_key,
                            call_ctx.fencing_token,
                            execution.unconsumed_inputs,
                        ));
                    }
                };
                let mut summary = Vec::with_capacity(76);
                summary.push(2_u8);
                summary.push(result_form.wire_code());
                summary.extend_from_slice(&verified_table_count.to_be_bytes());
                summary.extend_from_slice(&committed_at_unix_millis.to_be_bytes());
                summary.extend_from_slice(&state_digest_bytes64);
                (StorageOutput::Checkpoint(product), summary)
            }
        };

        let envelope_fencing_token = call_ctx.fencing_token.unwrap_or_else(FencingToken::initial);
        let envelope = match build_output_products_envelope(
            envelope_fencing_token,
            committed_at_unix_millis,
            slot_summary_bytes,
        ) {
            Ok(envelope) => envelope,
            Err(member_err) => {
                return Err(self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::PreEffectFailure,
                    member_err,
                    call_ctx.failure_scope,
                    call_ctx.idempotency_key,
                    call_ctx.fencing_token,
                    execution.unconsumed_inputs,
                ));
            }
        };

        if let Err(member_err) = commit_all_single_use_inputs(execution.unconsumed_inputs) {
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::PreEffectFailure,
                member_err,
                call_ctx.failure_scope,
                call_ctx.idempotency_key,
                call_ctx.fencing_token,
                StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            ));
        }

        guard.next_commit_unix_millis = committed_at_unix_millis;
        match candidate {
            StagedCommitCandidate::Transaction { staged, .. } => {
                guard
                    .tables
                    .insert(staged.table_schema, staged.working_table);
            }
            StagedCommitCandidate::Checkpoint { effect, .. } => match *effect {
                StagedCheckpointEffect::InsertCheckpoint { key, record, .. } => {
                    guard.checkpoints.insert(key, record);
                }
                StagedCheckpointEffect::CommitMigration {
                    key,
                    store_root,
                    target_version,
                    ..
                } => {
                    if let Some(StoredCheckpointRecord::Migration { committed, .. }) =
                        guard.checkpoints.get_mut(&key)
                    {
                        *committed = true;
                    }
                    guard
                        .active_schema_versions
                        .insert(store_root, target_version);
                }
                StagedCheckpointEffect::RestoreRoot {
                    store_root,
                    target_version,
                    root_tables_snapshot,
                    ..
                } => {
                    let keys_to_remove: Vec<StorageTableSchemaForm> = guard
                        .tables
                        .keys()
                        .copied()
                        .filter(|schema| schema.store_root() == store_root)
                        .collect();
                    for schema in keys_to_remove {
                        guard.tables.remove(&schema);
                    }
                    for (schema, rows) in root_tables_snapshot {
                        guard.tables.insert(schema, rows);
                    }
                    guard
                        .active_schema_versions
                        .insert(store_root, target_version);
                }
            },
        }

        if let Some(presented_token) = call_ctx.fencing_token {
            update_fencing_high_water(&mut guard.highest_fencing_token, presented_token);
        }

        guard.idempotency_records.insert(
            call_ctx.idempotency_key,
            IdempotencyRecord::SettledOutput {
                operation_form: execution.operation_form,
                input_fingerprint: execution.effective_fp,
                envelope,
                output: output.clone(),
            },
        );

        if guard.remaining_post_commit_failures >= 1 {
            guard.remaining_post_commit_failures =
                guard.remaining_post_commit_failures.saturating_sub(1);
            return Err(Box::new(StorageError::from_post_custody_member(
                PostCustodyMemberStorageErrorParams {
                    disposition: StoragePostCustodyDisposition::SettledPostEffectFailure,
                    member_id: self.declaration.member_id(),
                    source: Box::new(
                        StorageSubstituteMemberError::SimulatedPostCommitNotificationDrop {
                            operation_form: execution.operation_form,
                        },
                    ),
                    context: Some(Self::build_failure_context(
                        call_ctx.failure_scope,
                        call_ctx.idempotency_key,
                        call_ctx.fencing_token,
                    )),
                },
            )));
        }

        Ok(output)
    }
}
