//! Synchronous read-snapshot, verify-checkpoint, idempotency replay/conflict, lease-fencing, quota-isolation,
//! crash-rollback, and atomic commit state transitions for [`super::InMemoryStoragePort`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{FencingTokenComparison, InputFingerprint};

use crate::declaration::{
    MAX_SNAPSHOT_RETURNED_RECORDS, StorageCheckpointForm,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseView, StorageCheckpointResultForm, StorageKeyedRecordEntryView,
    StorageRootIdentifier, StorageSchemaVersion, StorageTableOperationView, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionResponseConstructorParams, StorageTransactionResponseProduct,
    StorageTransactionResponseView, StorageTransactionResultForm,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageDisposition,
    StorageError, StorageFailedOperationForm, StoragePreCustodyDisposition,
    StorageRecoverableRefusalDetail, StorageUnconsumedInputs, StorageZeroRecoveryRefusalDetail,
    ZeroRecoveryRefusalStorageErrorParams,
};
use crate::port::StorageOutput;

use super::interface::{
    BoundReachedEvent, ExistingIdempotencyDisposition, IdempotencyRecord, InternalPortExecReturn,
    MutatingCallContext, PreparedMutatingExecution, StagedInFlightMutation, StorageCheckpointKey,
    StorageSubstituteMemberError, StoredCheckpointRecord, SubstituteStoreState,
    ValidatedFreshInvocation,
};
use super::substitute::InMemoryStoragePort;
use super::substitute_helpers::store_root_budget_domain;
use super::substitute_staging::{build_observed_failure_envelope, commit_all_single_use_inputs};

const fn extract_mutation_operation_form(
    mutation: &StagedInFlightMutation,
) -> StorageFailedOperationForm {
    match mutation {
        StagedInFlightMutation::Transaction { form, .. } => {
            StorageFailedOperationForm::Transaction(*form)
        }
        StagedInFlightMutation::Checkpoint { form, .. } => {
            StorageFailedOperationForm::Checkpoint(*form)
        }
    }
}

const fn extract_mutation_fingerprint(
    mutation: &StagedInFlightMutation,
) -> Option<InputFingerprint> {
    match mutation {
        StagedInFlightMutation::Transaction { view, .. } => match view.fencing {
            StorageTransactionFencingView::ReadOnly => None,
            StorageTransactionFencingView::StageIdempotent {
                input_fingerprint, ..
            }
            | StorageTransactionFencingView::LeaseFenced {
                input_fingerprint, ..
            } => Some(input_fingerprint),
        },
        StagedInFlightMutation::Checkpoint { request_view, .. } => {
            Some(request_view.input_fingerprint)
        }
    }
}

impl InMemoryStoragePort {
    fn execute_read_snapshot(
        &self,
        guard: &SubstituteStoreState,
        call_ctx: MutatingCallContext,
        table_schema: StorageTableSchemaForm,
        operations: &[StorageTableOperationView],
    ) -> InternalPortExecReturn {
        let mut matched: BTreeMap<Vec<u8>, StorageKeyedRecordEntryView> = BTreeMap::new();
        if let Some(table_rows) = guard.tables.get(&table_schema) {
            for op in operations {
                match op {
                    StorageTableOperationView::GetByKey { key } => {
                        let sort_bytes = match key.canonical_sort_bytes() {
                            Ok(bytes) => bytes,
                            Err(decl_err) => {
                                return Err(self.build_pre_custody_member_error(
                                    StoragePreCustodyDisposition::ValueRefusal,
                                    StorageSubstituteMemberError::Declaration(decl_err),
                                    call_ctx.failure_scope,
                                    call_ctx.idempotency_key,
                                    call_ctx.fencing_token,
                                    StorageUnconsumedInputs::from_empty(
                                        EmptyStorageUnconsumedInputsParams,
                                    ),
                                ));
                            }
                        };
                        if let Some(entry) = table_rows.get(&sort_bytes) {
                            matched.insert(sort_bytes, entry.clone());
                        }
                    }
                    StorageTableOperationView::RangeScan {
                        start_key_inclusive,
                        end_key_inclusive,
                        max_records,
                    } => {
                        let (start_bytes, end_bytes) = match (
                            start_key_inclusive.canonical_sort_bytes(),
                            end_key_inclusive.canonical_sort_bytes(),
                        ) {
                            (Ok(s), Ok(e)) => (s, e),
                            (Err(decl_err), _) | (_, Err(decl_err)) => {
                                return Err(self.build_pre_custody_member_error(
                                    StoragePreCustodyDisposition::ValueRefusal,
                                    StorageSubstituteMemberError::Declaration(decl_err),
                                    call_ctx.failure_scope,
                                    call_ctx.idempotency_key,
                                    call_ctx.fencing_token,
                                    StorageUnconsumedInputs::from_empty(
                                        EmptyStorageUnconsumedInputsParams,
                                    ),
                                ));
                            }
                        };
                        let scan_cap = usize::from(*max_records);
                        for (k, entry) in table_rows.range(start_bytes..=end_bytes).take(scan_cap) {
                            matched.insert(k.clone(), entry.clone());
                        }
                    }
                    StorageTableOperationView::UpsertRecord { .. }
                    | StorageTableOperationView::CompareAndSwapRecord { .. }
                    | StorageTableOperationView::DeleteByKey { .. } => {}
                }
            }
        }

        let records: Vec<StorageKeyedRecordEntryView> = matched
            .into_values()
            .take(MAX_SNAPSHOT_RETURNED_RECORDS)
            .collect();
        let response = StorageTransactionResponseProduct::try_new(
            StorageTransactionResponseConstructorParams {
                form: StorageTransactionResultForm::SnapshotRecords { table_schema },
                view: StorageTransactionResponseView::SnapshotRecords { records },
            },
        )
        .map_err(|decl_err| {
            self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::ValueRefusal,
                StorageSubstituteMemberError::Declaration(decl_err),
                call_ctx.failure_scope,
                call_ctx.idempotency_key,
                call_ctx.fencing_token,
                StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            )
        })?;
        Ok(StorageOutput::Transaction(response))
    }

    fn execute_verify_checkpoint(
        &self,
        guard: &mut SubstituteStoreState,
        call_ctx: MutatingCallContext,
        store_root: StorageRootIdentifier,
        schema_version: StorageSchemaVersion,
        request_view: &crate::declaration::StorageCheckpointRequestView,
    ) -> InternalPortExecReturn {
        let cp_key = StorageCheckpointKey {
            store_root,
            checkpoint_id_bytes64: request_view.checkpoint_id_bytes64,
        };
        let (verified_table_count, state_digest_bytes64) = match guard.checkpoints.get(&cp_key) {
            Some(StoredCheckpointRecord::ConsistentSnapshot {
                schema_version: actual_version,
                verified_table_count,
                state_digest_bytes64,
                ..
            }) => {
                if *actual_version != schema_version {
                    return Err(self.build_pre_custody_member_error(
                        StoragePreCustodyDisposition::ValueRefusal,
                        StorageSubstituteMemberError::CheckpointVersionMismatch {
                            store_root,
                            expected_version: schema_version,
                            actual_version: *actual_version,
                        },
                        call_ctx.failure_scope,
                        call_ctx.idempotency_key,
                        call_ctx.fencing_token,
                        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                    ));
                }
                (*verified_table_count, *state_digest_bytes64)
            }
            Some(StoredCheckpointRecord::Migration { .. }) | None => {
                return Err(self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::ValueRefusal,
                    StorageSubstituteMemberError::CheckpointNotFound { store_root },
                    call_ctx.failure_scope,
                    call_ctx.idempotency_key,
                    call_ctx.fencing_token,
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                ));
            }
        };

        let completed_at_unix_millis =
            guard.advance_commit_timestamp(request_view.requested_at_unix_millis);
        let response =
            StorageCheckpointResponseProduct::try_new(StorageCheckpointResponseConstructorParams {
                form: StorageCheckpointResultForm::CheckpointVerifiedReceipt {
                    store_root,
                    schema_version,
                },
                view: StorageCheckpointResponseView {
                    checkpoint_id_bytes64: request_view.checkpoint_id_bytes64,
                    completed_at_unix_millis,
                    authoritative_fencing_token: request_view.fencing_token,
                    verified_table_count,
                    state_digest_bytes64,
                },
            })
            .map_err(|decl_err| {
                self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::ValueRefusal,
                    StorageSubstituteMemberError::Declaration(decl_err),
                    call_ctx.failure_scope,
                    call_ctx.idempotency_key,
                    call_ctx.fencing_token,
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                )
            })?;
        Ok(StorageOutput::Checkpoint(response))
    }

    fn check_existing_idempotency_record(
        &self,
        guard: &SubstituteStoreState,
        call_ctx: MutatingCallContext,
        operation_form: StorageFailedOperationForm,
        unconsumed_inputs: StorageUnconsumedInputs,
        is_replay: &mut bool,
    ) -> ExistingIdempotencyDisposition {
        let Some(existing) = guard.idempotency_records.get(&call_ctx.idempotency_key) else {
            return ExistingIdempotencyDisposition::Proceed(unconsumed_inputs);
        };

        let fp_mismatch = match call_ctx.input_fingerprint {
            Some(presented_fp) => existing
                .input_fingerprint()
                .verify_matches(&presented_fp)
                .is_err(),
            None => false,
        };
        if existing.operation_form() != operation_form || fp_mismatch {
            return ExistingIdempotencyDisposition::Resolved(Err(Box::new(
                StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
                    disposition: StoragePreCustodyDisposition::ValueRefusal,
                    detail: StorageRecoverableRefusalDetail::KeyPayloadMismatch,
                    context: Some(Self::build_failure_context(
                        call_ctx.failure_scope,
                        call_ctx.idempotency_key,
                        call_ctx.fencing_token,
                    )),
                    unconsumed_single_use_inputs: unconsumed_inputs,
                }),
            )));
        }

        match existing {
            IdempotencyRecord::ClaimedSingleUseOutput { .. } => {
                ExistingIdempotencyDisposition::Resolved(Err(Box::new(
                    StorageError::from_zero_recovery_refusal(
                        ZeroRecoveryRefusalStorageErrorParams {
                            disposition: StorageDisposition::ValueRefusal,
                            detail: StorageZeroRecoveryRefusalDetail::AlreadyClaimedSingleUseOutput,
                            context: Some(Self::build_failure_context(
                                call_ctx.failure_scope,
                                call_ctx.idempotency_key,
                                call_ctx.fencing_token,
                            )),
                        },
                    ),
                )))
            }
            IdempotencyRecord::ObservedFailure {
                record_version,
                authoritative_fencing_token,
                settled_at_unix_millis,
                observed_fact_kind,
                ..
            } => {
                *is_replay = true;
                match build_observed_failure_envelope(
                    *record_version,
                    *authoritative_fencing_token,
                    *settled_at_unix_millis,
                    *observed_fact_kind,
                ) {
                    Ok(outcome) => ExistingIdempotencyDisposition::Resolved(Err(Box::new(
                        StorageError::from_zero_recovery_refusal(
                            ZeroRecoveryRefusalStorageErrorParams {
                                disposition: StorageDisposition::ValueRefusal,
                                detail: StorageZeroRecoveryRefusalDetail::ReplayedFailure {
                                    outcome,
                                },
                                context: Some(Self::build_failure_context(
                                    call_ctx.failure_scope,
                                    call_ctx.idempotency_key,
                                    call_ctx.fencing_token,
                                )),
                            },
                        ),
                    ))),
                    Err(member_err) => ExistingIdempotencyDisposition::Resolved(Err(self
                        .build_pre_custody_member_error(
                            StoragePreCustodyDisposition::PreEffectFailure,
                            member_err,
                            call_ctx.failure_scope,
                            call_ctx.idempotency_key,
                            call_ctx.fencing_token,
                            unconsumed_inputs,
                        ))),
                }
            }
            IdempotencyRecord::SettledOutput { output, .. } => {
                *is_replay = true;
                let cloned_output = output.clone();
                if let Err(member_err) = commit_all_single_use_inputs(unconsumed_inputs) {
                    return ExistingIdempotencyDisposition::Resolved(Err(self
                        .build_pre_custody_member_error(
                            StoragePreCustodyDisposition::PreEffectFailure,
                            member_err,
                            call_ctx.failure_scope,
                            call_ctx.idempotency_key,
                            call_ctx.fencing_token,
                            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                        )));
                }
                ExistingIdempotencyDisposition::Resolved(Ok(cloned_output))
            }
            IdempotencyRecord::InFlightLease {
                active_lease_token, ..
            } => {
                let supersedes = match call_ctx.fencing_token {
                    None => false,
                    Some(presented_token) => {
                        match presented_token.compare_to_grant(*active_lease_token) {
                            FencingTokenComparison::Superseded
                            | FencingTokenComparison::Current => false,
                            FencingTokenComparison::AheadOfGrant => true,
                        }
                    }
                };
                if !supersedes {
                    ExistingIdempotencyDisposition::Resolved(Err(Box::new(
                        StorageError::from_pre_custody_refusal(
                            PreCustodyRefusalStorageErrorParams {
                                disposition: StoragePreCustodyDisposition::ValueRefusal,
                                detail: StorageRecoverableRefusalDetail::LiveLeaseConflict,
                                context: Some(Self::build_failure_context(
                                    call_ctx.failure_scope,
                                    call_ctx.idempotency_key,
                                    call_ctx.fencing_token,
                                )),
                                unconsumed_single_use_inputs: unconsumed_inputs,
                            },
                        ),
                    )))
                } else {
                    ExistingIdempotencyDisposition::Proceed(unconsumed_inputs)
                }
            }
        }
    }

    pub(super) fn execute_validated_fresh(
        &self,
        guard: &mut SubstituteStoreState,
        call_ctx: MutatingCallContext,
        fresh: ValidatedFreshInvocation,
        bound_reached: &mut Option<BoundReachedEvent>,
        is_replay: &mut bool,
    ) -> InternalPortExecReturn {
        match &fresh.mutation {
            StagedInFlightMutation::Transaction {
                form: StorageTransactionForm::ReadSnapshot { table_schema },
                view,
            } => {
                return self.execute_read_snapshot(
                    guard,
                    call_ctx,
                    *table_schema,
                    &view.operations,
                );
            }
            StagedInFlightMutation::Checkpoint {
                form:
                    StorageCheckpointForm::VerifyCheckpoint {
                        store_root,
                        schema_version,
                    },
                request_view,
                ..
            } => {
                return self.execute_verify_checkpoint(
                    guard,
                    call_ctx,
                    *store_root,
                    *schema_version,
                    request_view,
                );
            }
            StagedInFlightMutation::Transaction {
                form:
                    StorageTransactionForm::AtomicWrite { .. }
                    | StorageTransactionForm::LeaseFencedAtomicWrite { .. },
                ..
            }
            | StagedInFlightMutation::Checkpoint {
                form:
                    StorageCheckpointForm::CreateCheckpoint { .. }
                    | StorageCheckpointForm::PrepareMigration { .. }
                    | StorageCheckpointForm::CommitMigration { .. }
                    | StorageCheckpointForm::RollbackCheckpoint { .. },
                ..
            } => {}
        }

        let operation_form = extract_mutation_operation_form(&fresh.mutation);
        let unconsumed_inputs = match self.check_existing_idempotency_record(
            guard,
            call_ctx,
            operation_form,
            fresh.unconsumed_inputs,
            is_replay,
        ) {
            ExistingIdempotencyDisposition::Resolved(result) => return result,
            ExistingIdempotencyDisposition::Proceed(inputs) => inputs,
        };

        let Some(effective_fp) = call_ctx
            .input_fingerprint
            .or_else(|| extract_mutation_fingerprint(&fresh.mutation))
        else {
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::ValueRefusal,
                StorageSubstituteMemberError::PayloadMetadataDisagreesWithRequest {
                    operation_form,
                },
                call_ctx.failure_scope,
                call_ctx.idempotency_key,
                call_ctx.fencing_token,
                unconsumed_inputs,
            ));
        };

        self.execute_mutating_invocation(
            guard,
            call_ctx,
            PreparedMutatingExecution {
                operation_form,
                effective_fp,
                mutation: fresh.mutation,
                unconsumed_inputs,
            },
            bound_reached,
        )
    }

    pub(super) fn execute_validated_resume(
        &self,
        guard: &mut SubstituteStoreState,
        call_ctx: MutatingCallContext,
        operation_form: StorageFailedOperationForm,
        bound_reached: &mut Option<BoundReachedEvent>,
        is_replay: &mut bool,
    ) -> InternalPortExecReturn {
        let unconsumed_inputs = match self.check_existing_idempotency_record(
            guard,
            call_ctx,
            operation_form,
            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            is_replay,
        ) {
            ExistingIdempotencyDisposition::Resolved(result) => return result,
            ExistingIdempotencyDisposition::Proceed(inputs) => inputs,
        };

        let (staged_mutation, recorded_fp) = match guard
            .idempotency_records
            .get(&call_ctx.idempotency_key)
        {
            Some(IdempotencyRecord::InFlightLease {
                staged_mutation: Some(mutation),
                input_fingerprint,
                ..
            }) => ((**mutation).clone(), *input_fingerprint),
            Some(
                IdempotencyRecord::InFlightLease {
                    staged_mutation: None,
                    ..
                }
                | IdempotencyRecord::ObservedFailure { .. }
                | IdempotencyRecord::ClaimedSingleUseOutput { .. }
                | IdempotencyRecord::SettledOutput { .. },
            )
            | None => {
                return Err(self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::ValueRefusal,
                    StorageSubstituteMemberError::UnknownResumeIdempotencyKey { operation_form },
                    call_ctx.failure_scope,
                    call_ctx.idempotency_key,
                    call_ctx.fencing_token,
                    unconsumed_inputs,
                ));
            }
        };

        self.execute_mutating_invocation(
            guard,
            call_ctx,
            PreparedMutatingExecution {
                operation_form,
                effective_fp: recorded_fp,
                mutation: staged_mutation,
                unconsumed_inputs,
            },
            bound_reached,
        )
    }

    fn execute_mutating_invocation(
        &self,
        guard: &mut SubstituteStoreState,
        call_ctx: MutatingCallContext,
        execution: PreparedMutatingExecution,
        bound_reached: &mut Option<BoundReachedEvent>,
    ) -> InternalPortExecReturn {
        if let (Some(presented_token), Some(authoritative_floor)) =
            (call_ctx.fencing_token, guard.highest_fencing_token)
        {
            match presented_token.compare_to_grant(authoritative_floor) {
                FencingTokenComparison::Superseded | FencingTokenComparison::Current => {
                    return Err(self.build_pre_custody_member_error(
                        StoragePreCustodyDisposition::ValueRefusal,
                        StorageSubstituteMemberError::SupersededFencingToken {
                            presented: presented_token,
                            authoritative_floor,
                        },
                        call_ctx.failure_scope,
                        call_ctx.idempotency_key,
                        call_ctx.fencing_token,
                        execution.unconsumed_inputs,
                    ));
                }
                FencingTokenComparison::AheadOfGrant => {}
            }
        }

        let target_budget_domain = match execution.operation_form {
            StorageFailedOperationForm::Transaction(tx_form) => {
                tx_form.table_schema().budget_domain()
            }
            StorageFailedOperationForm::Checkpoint(cp_form) => {
                store_root_budget_domain(cp_form.store_root())
            }
        };
        if guard.exhausted_budget_domain == Some(target_budget_domain) {
            *bound_reached = Some(BoundReachedEvent::BudgetQuota {
                budget_domain: target_budget_domain,
            });
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::ValueRefusal,
                StorageSubstituteMemberError::BudgetQuotaExhausted {
                    budget_domain: target_budget_domain,
                },
                call_ctx.failure_scope,
                call_ctx.idempotency_key,
                call_ctx.fencing_token,
                execution.unconsumed_inputs,
            ));
        }

        self.stage_and_settle_mutation(guard, call_ctx, execution)
    }
}
