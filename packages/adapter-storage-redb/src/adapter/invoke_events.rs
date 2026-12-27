//! Span metadata projection, plan-form helpers, structured outcome event emission, and
//! [`lift_redb_storage_error`] helpers for [`super::RedbStorageAdapter`] (`XA-04@v4`, `RO-04`, `RO-05@v2`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, StageIdempotencyKey,
};
use storage_port::declaration::{
    StorageCheckpointForm, StorageCheckpointOperationKind, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionMode,
};
use storage_port::error::{
    ScopedStorageFailureContextParams, StorageDisposition, StorageError, StorageFailureContext,
    StorageFailureScope, StorageUnconsumedInputs,
};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload, StoragePortParams,
};

use crate::error::{
    LiftRedbStorageErrorDeps, LiftRedbStorageErrorParams, LiftRedbStorageErrorPayload,
    RedbStorageError, RedbStorageFailure, RedbStorageFailureParams, lift_redb_storage_error,
};

use super::interface::REDB_STORAGE_TRACING_TARGET;

pub(super) struct InvokeSpanMeta {
    pub(super) operation_domain: &'static str,
    pub(super) store_root: StorageRootIdentifier,
    pub(super) operation_form: &'static str,
    pub(super) idempotency_scope: IdempotencyScopeKind,
    pub(super) envelope_kind: &'static str,
}

pub(super) const fn project_plan_tx_form(
    expected_table_schema: StorageTableSchemaForm,
    required_mode: StorageTransactionMode,
    requires_fencing_token: bool,
) -> StorageTransactionForm {
    match (required_mode, requires_fencing_token) {
        (StorageTransactionMode::ReadOnlySnapshot, _) => StorageTransactionForm::ReadSnapshot {
            table_schema: expected_table_schema,
        },
        (StorageTransactionMode::ReadWriteAtomic, false) => StorageTransactionForm::AtomicWrite {
            table_schema: expected_table_schema,
        },
        (StorageTransactionMode::ReadWriteAtomic, true) => {
            StorageTransactionForm::LeaseFencedAtomicWrite {
                table_schema: expected_table_schema,
            }
        }
    }
}

pub(super) const fn project_plan_cp_form(
    target_store_root: StorageRootIdentifier,
    operation_kind: StorageCheckpointOperationKind,
    source_or_active_version: StorageSchemaVersion,
    target_version: StorageSchemaVersion,
) -> StorageCheckpointForm {
    match operation_kind {
        StorageCheckpointOperationKind::CreateConsistentCheckpoint => {
            StorageCheckpointForm::CreateCheckpoint {
                store_root: target_store_root,
                schema_version: source_or_active_version,
            }
        }
        StorageCheckpointOperationKind::VerifyCheckpointIntegrity => {
            StorageCheckpointForm::VerifyCheckpoint {
                store_root: target_store_root,
                schema_version: source_or_active_version,
            }
        }
        StorageCheckpointOperationKind::PrepareSchemaMigration => {
            StorageCheckpointForm::PrepareMigration {
                store_root: target_store_root,
                source_version: source_or_active_version,
                target_version,
            }
        }
        StorageCheckpointOperationKind::CommitSchemaMigration => {
            StorageCheckpointForm::CommitMigration {
                store_root: target_store_root,
                source_version: source_or_active_version,
                target_version,
            }
        }
        StorageCheckpointOperationKind::RollbackToCheckpoint => {
            StorageCheckpointForm::RollbackCheckpoint {
                store_root: target_store_root,
                target_version,
            }
        }
    }
}

pub(super) fn project_span_meta(
    params: StoragePortParams,
    payload: &StoragePayload,
) -> InvokeSpanMeta {
    let idempotency_scope = payload.idempotency_key.scope_kind();
    match &payload.envelope {
        StorageInvocationEnvelope::Fresh(StorageInput::Transaction(tx_inputs)) => {
            let tx_form = tx_inputs.request().form();
            InvokeSpanMeta {
                operation_domain: "transaction",
                store_root: tx_form.table_schema().store_root(),
                operation_form: tx_form.name(),
                idempotency_scope,
                envelope_kind: "fresh",
            }
        }
        StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(cp_inputs)) => {
            let cp_form = cp_inputs.request.form();
            InvokeSpanMeta {
                operation_domain: "checkpoint",
                store_root: cp_form.store_root(),
                operation_form: cp_form.name(),
                idempotency_scope,
                envelope_kind: "fresh",
            }
        }
        StorageInvocationEnvelope::ResumeByKey => match params.plan_params.operation_plan() {
            StorageStageOperationPlan::Transaction {
                expected_table_schema,
                required_mode,
                requires_fencing_token,
                ..
            } => {
                let tx_form = project_plan_tx_form(
                    expected_table_schema,
                    required_mode,
                    requires_fencing_token,
                );
                InvokeSpanMeta {
                    operation_domain: "transaction",
                    store_root: expected_table_schema.store_root(),
                    operation_form: tx_form.name(),
                    idempotency_scope,
                    envelope_kind: "resume_by_key",
                }
            }
            StorageStageOperationPlan::Checkpoint {
                target_store_root,
                operation_kind,
                source_or_active_version,
                target_version,
            } => {
                let cp_form = project_plan_cp_form(
                    target_store_root,
                    operation_kind,
                    source_or_active_version,
                    target_version,
                );
                InvokeSpanMeta {
                    operation_domain: "checkpoint",
                    store_root: target_store_root,
                    operation_form: cp_form.name(),
                    idempotency_scope,
                    envelope_kind: "resume_by_key",
                }
            }
        },
    }
}

pub(super) const fn build_failure_context(
    scope: StorageFailureScope,
    idempotency_key: StageIdempotencyKey,
    fencing_token: Option<FencingToken>,
) -> StorageFailureContext {
    StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
        scope,
        stage_idempotency_key: Some(idempotency_key),
        fencing_token,
    })
}

pub(super) fn emit_ok_outcome_event(output: &StorageOutput) {
    let result_form = match output {
        StorageOutput::Transaction(tx) => tx.form().name(),
        StorageOutput::Checkpoint(cp) => cp.form().name(),
    };
    tracing::info!(
        target: REDB_STORAGE_TRACING_TARGET,
        outcome = "ok",
        result_form = result_form,
        "redb_storage_invoke_completed"
    );
}

pub(super) fn emit_refusal_outcome_event(
    disposition: StorageDisposition,
    refusal_kind: &'static str,
) {
    tracing::warn!(
        target: REDB_STORAGE_TRACING_TARGET,
        outcome = "err",
        disposition = disposition.name(),
        refusal_kind = refusal_kind,
        "redb_storage_invoke_refused"
    );
}

const fn member_error_kind_name(err: &RedbStorageError) -> &'static str {
    match err {
        RedbStorageError::Declaration(_) => "declaration",
        RedbStorageError::StorageDeclaration(_) => "storage_declaration",
        RedbStorageError::FilesystemDeclaration(_) => "filesystem_declaration",
        RedbStorageError::Filesystem(_) => "filesystem",
        RedbStorageError::StoreRootOutOfScope { .. } => "store_root_out_of_scope",
        RedbStorageError::TableInvariant { violation, .. } => violation.name(),
        RedbStorageError::CheckpointPrecondition { .. } => "checkpoint_precondition",
        RedbStorageError::CallDeadlineExceeded { .. } => "call_deadline_exceeded",
        RedbStorageError::Engine { kind, .. } => kind.name(),
    }
}

pub(super) fn lift_member_error_with_event(
    error: RedbStorageError,
    scope: StorageFailureScope,
    idempotency_key: StageIdempotencyKey,
    fencing_token: Option<FencingToken>,
    unconsumed_inputs: StorageUnconsumedInputs,
) -> Box<StorageError> {
    let disposition = error.disposition();
    let kind_name = member_error_kind_name(&error);
    tracing::warn!(
        target: REDB_STORAGE_TRACING_TARGET,
        outcome = "err",
        disposition = disposition.name(),
        member_error_kind = kind_name,
        "redb_storage_invoke_failed"
    );
    let failure = if unconsumed_inputs.is_empty() {
        RedbStorageFailure::without_unconsumed_inputs(error)
    } else {
        match RedbStorageFailure::try_new(RedbStorageFailureParams {
            error,
            unconsumed_inputs,
        }) {
            Ok(failure) => failure,
            Err(construction_err) => {
                RedbStorageFailure::without_unconsumed_inputs(construction_err.into_parts().error)
            }
        }
    };
    Box::new(lift_redb_storage_error(
        &LiftRedbStorageErrorDeps {},
        LiftRedbStorageErrorParams {
            context: Some(build_failure_context(scope, idempotency_key, fencing_token)),
        },
        LiftRedbStorageErrorPayload { failure },
    ))
}
