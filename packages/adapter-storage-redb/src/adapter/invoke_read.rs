//! Synchronous read-snapshot, checkpoint-verification, idempotency replay/conflict checks, and
//! single-use custody commit helpers for [`super::RedbStorageAdapter`] (`XA-03@v2`, `XA-04@v4`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use storage_port::declaration::{
    MAX_SNAPSHOT_RETURNED_RECORDS, StorageCheckpointOperationKind, StorageCheckpointRequestView,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseView, StorageCheckpointResultForm, StorageDeclarationError,
    StorageKeyedRecordEntryView, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableOperationView, StorageTableSchemaForm, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseProduct, StorageTransactionResponseView,
    StorageTransactionResultForm,
};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageDisposition,
    StorageError, StorageFailedOperationForm, StorageFailureScope, StoragePreCustodyDisposition,
    StorageRecoverableRefusalDetail, StorageSingleUseInput, StorageUnconsumedInputs,
    StorageZeroRecoveryRefusalDetail, ZeroRecoveryRefusalStorageErrorParams,
};
use storage_port::port::StorageOutput;

use crate::error::RedbStorageError;

use super::engine_backend::{
    IdempotencyRecord, RedbEngineState, StorageCheckpointKey, StoredCheckpointRecord,
};
use super::invoke_events::{
    build_failure_context, emit_ok_outcome_event, emit_refusal_outcome_event,
    lift_member_error_with_event,
};

pub(super) struct CallMeta {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) input_fingerprint: Option<InputFingerprint>,
    pub(super) failure_scope: StorageFailureScope,
}

pub(super) fn commit_single_use_inputs(
    unconsumed: StorageUnconsumedInputs,
) -> Result<(), RedbStorageError> {
    let params = SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    };
    for item in unconsumed.into_vec() {
        match item {
            StorageSingleUseInput::CheckpointTicket(ticket) => {
                ticket.commit(params).map_err(|err| {
                    RedbStorageError::StorageDeclaration(Box::new(err.reason().clone()))
                })?;
            }
            StorageSingleUseInput::DeploymentId(deploy) => {
                deploy.commit(params).map_err(|err| {
                    RedbStorageError::StorageDeclaration(Box::new(
                        StorageDeclarationError::DeploymentIdentity(err.reason().clone()),
                    ))
                })?;
            }
            StorageSingleUseInput::BoundaryWrapper(wrapper) => {
                wrapper.commit(params).map_err(|err| {
                    RedbStorageError::StorageDeclaration(Box::new(
                        StorageDeclarationError::SingleUseWrapper(err.reason),
                    ))
                })?;
            }
        }
    }
    Ok(())
}

fn build_observed_failure_envelope(
    record_version: SettlementOutcomeRecordVersion,
    authoritative_fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    observed_fact_kind: ObservedSettlementFactKind,
) -> Result<SettlementOutcomeEnvelope, RedbStorageError> {
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: observed_fact_kind,
            observed_at_unix_millis: settled_at_unix_millis,
            observed_fact_bytes: Vec::new(),
        })
        .map_err(|err| {
            RedbStorageError::StorageDeclaration(Box::new(
                StorageDeclarationError::IdempotencyPrimitive(err),
            ))
        })?;
    SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version,
        fencing_token: authoritative_fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observation),
    })
    .map_err(|err| {
        RedbStorageError::StorageDeclaration(Box::new(
            StorageDeclarationError::IdempotencyPrimitive(err),
        ))
    })
}

pub(super) enum IdempotencyLookupOutcome {
    Proceed(StorageUnconsumedInputs),
    Resolved(Box<Result<StorageOutput, Box<StorageError>>>),
}

pub(super) fn check_existing_idempotency(
    state: &RedbEngineState,
    meta: &CallMeta,
    operation_form: StorageFailedOperationForm,
    unconsumed_inputs: StorageUnconsumedInputs,
) -> IdempotencyLookupOutcome {
    let Some(existing) = state.idempotency_records.get(&meta.idempotency_key) else {
        return IdempotencyLookupOutcome::Proceed(unconsumed_inputs);
    };

    let fp_mismatch = match meta.input_fingerprint {
        Some(presented_fp) => existing
            .input_fingerprint()
            .verify_matches(&presented_fp)
            .is_err(),
        None => false,
    };
    if existing.operation_form() != operation_form || fp_mismatch {
        emit_refusal_outcome_event(StorageDisposition::ValueRefusal, "key_payload_mismatch");
        return IdempotencyLookupOutcome::Resolved(Box::new(Err(Box::new(
            StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
                disposition: StoragePreCustodyDisposition::ValueRefusal,
                detail: StorageRecoverableRefusalDetail::KeyPayloadMismatch,
                context: Some(build_failure_context(
                    meta.failure_scope,
                    meta.idempotency_key,
                    meta.fencing_token,
                )),
                unconsumed_single_use_inputs: unconsumed_inputs,
            }),
        ))));
    }

    match existing {
        IdempotencyRecord::ObservedFailure {
            record_version,
            authoritative_fencing_token,
            settled_at_unix_millis,
            observed_fact_kind,
            ..
        } => match build_observed_failure_envelope(
            *record_version,
            *authoritative_fencing_token,
            *settled_at_unix_millis,
            *observed_fact_kind,
        ) {
            Ok(outcome) => {
                emit_refusal_outcome_event(StorageDisposition::ValueRefusal, "replayed_failure");
                IdempotencyLookupOutcome::Resolved(Box::new(Err(Box::new(
                    StorageError::from_zero_recovery_refusal(
                        ZeroRecoveryRefusalStorageErrorParams {
                            disposition: StorageDisposition::ValueRefusal,
                            detail: StorageZeroRecoveryRefusalDetail::ReplayedFailure { outcome },
                            context: Some(build_failure_context(
                                meta.failure_scope,
                                meta.idempotency_key,
                                meta.fencing_token,
                            )),
                        },
                    ),
                ))))
            }
            Err(err) => {
                IdempotencyLookupOutcome::Resolved(Box::new(Err(lift_member_error_with_event(
                    err,
                    meta.failure_scope,
                    meta.idempotency_key,
                    meta.fencing_token,
                    unconsumed_inputs,
                ))))
            }
        },
        IdempotencyRecord::SettledOutput { output, .. } => {
            let cloned_output = output.clone();
            if let Err(err) = commit_single_use_inputs(unconsumed_inputs) {
                return IdempotencyLookupOutcome::Resolved(Box::new(Err(
                    lift_member_error_with_event(
                        err,
                        meta.failure_scope,
                        meta.idempotency_key,
                        meta.fencing_token,
                        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                    ),
                )));
            }
            emit_ok_outcome_event(&cloned_output);
            IdempotencyLookupOutcome::Resolved(Box::new(Ok(cloned_output)))
        }
    }
}

pub(super) fn execute_read_snapshot(
    state: &RedbEngineState,
    meta: &CallMeta,
    table_schema: StorageTableSchemaForm,
    operations: &[StorageTableOperationView],
) -> Result<StorageOutput, Box<StorageError>> {
    let table_rows = state.read_table_rows(table_schema).map_err(|err| {
        lift_member_error_with_event(
            err,
            meta.failure_scope,
            meta.idempotency_key,
            meta.fencing_token,
            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
        )
    })?;
    let mut matched: BTreeMap<Vec<u8>, StorageKeyedRecordEntryView> = BTreeMap::new();
    for op in operations {
        match op {
            StorageTableOperationView::GetByKey { key } => {
                let sort_bytes = key.canonical_sort_bytes().map_err(|decl_err| {
                    lift_member_error_with_event(
                        RedbStorageError::StorageDeclaration(Box::new(decl_err)),
                        meta.failure_scope,
                        meta.idempotency_key,
                        meta.fencing_token,
                        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                    )
                })?;
                if let Some(entry) = table_rows.get(&sort_bytes) {
                    matched.insert(sort_bytes, entry.clone());
                }
            }
            StorageTableOperationView::RangeScan {
                start_key_inclusive,
                end_key_inclusive,
                max_records,
            } => {
                let start_bytes = start_key_inclusive.canonical_sort_bytes().map_err(|e| {
                    lift_member_error_with_event(
                        RedbStorageError::StorageDeclaration(Box::new(e)),
                        meta.failure_scope,
                        meta.idempotency_key,
                        meta.fencing_token,
                        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                    )
                })?;
                let end_bytes = end_key_inclusive.canonical_sort_bytes().map_err(|e| {
                    lift_member_error_with_event(
                        RedbStorageError::StorageDeclaration(Box::new(e)),
                        meta.failure_scope,
                        meta.idempotency_key,
                        meta.fencing_token,
                        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                    )
                })?;
                for (k, entry) in table_rows
                    .range(start_bytes..=end_bytes)
                    .take(usize::from(*max_records))
                {
                    matched.insert(k.clone(), entry.clone());
                }
            }
            StorageTableOperationView::UpsertRecord { .. }
            | StorageTableOperationView::CompareAndSwapRecord { .. }
            | StorageTableOperationView::DeleteByKey { .. } => {}
        }
    }
    let records: Vec<StorageKeyedRecordEntryView> = matched
        .into_values()
        .take(MAX_SNAPSHOT_RETURNED_RECORDS)
        .collect();
    let response =
        StorageTransactionResponseProduct::try_new(StorageTransactionResponseConstructorParams {
            form: StorageTransactionResultForm::SnapshotRecords { table_schema },
            view: StorageTransactionResponseView::SnapshotRecords { records },
        })
        .map_err(|decl_err| {
            lift_member_error_with_event(
                RedbStorageError::StorageDeclaration(Box::new(decl_err)),
                meta.failure_scope,
                meta.idempotency_key,
                meta.fencing_token,
                StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            )
        })?;
    let output = StorageOutput::Transaction(response);
    emit_ok_outcome_event(&output);
    Ok(output)
}

pub(super) fn execute_verify_checkpoint(
    state: &mut RedbEngineState,
    meta: &CallMeta,
    store_root: StorageRootIdentifier,
    schema_version: StorageSchemaVersion,
    request_view: &StorageCheckpointRequestView,
) -> Result<StorageOutput, Box<StorageError>> {
    let cp_key = StorageCheckpointKey {
        store_root,
        checkpoint_id_bytes64: request_view.checkpoint_id_bytes64,
    };
    let (verified_table_count, state_digest_bytes64) = match state.checkpoints.get(&cp_key) {
        Some(StoredCheckpointRecord::ConsistentSnapshot {
            schema_version: actual_version,
            verified_table_count,
            state_digest_bytes64,
            ..
        }) if *actual_version == schema_version => (*verified_table_count, *state_digest_bytes64),
        Some(
            StoredCheckpointRecord::ConsistentSnapshot { .. }
            | StoredCheckpointRecord::Migration { .. },
        )
        | None => {
            return Err(lift_member_error_with_event(
                RedbStorageError::CheckpointPrecondition {
                    store_root,
                    operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
                },
                meta.failure_scope,
                meta.idempotency_key,
                meta.fencing_token,
                StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            ));
        }
    };
    let completed_at_unix_millis =
        state.advance_commit_timestamp(request_view.requested_at_unix_millis);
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
            lift_member_error_with_event(
                RedbStorageError::StorageDeclaration(Box::new(decl_err)),
                meta.failure_scope,
                meta.idempotency_key,
                meta.fencing_token,
                StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            )
        })?;
    let output = StorageOutput::Checkpoint(response);
    emit_ok_outcome_event(&output);
    Ok(output)
}
