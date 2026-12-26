//! Acceptance form projection and budget-domain projection helpers for [`super::InMemoryStoragePort`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::acceptance::{
    StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageTransactionInputForms,
};
use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointForm, StorageCheckpointOperationKind, StorageInputSlot,
    StoragePlanParams, StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionMode,
};
use crate::error::{StorageFailedOperationForm, StorageFailureScope};
use crate::port::StorageInput;

use super::interface::{FreshInputAcceptanceProjection, ResumePlanAcceptanceProjection};

const fn project_plan_transaction_form(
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

const fn project_plan_checkpoint_form(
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

pub(super) const fn store_root_budget_domain(
    store_root: StorageRootIdentifier,
) -> StorageBudgetDomain {
    match store_root {
        StorageRootIdentifier::PlaintextCas => StorageBudgetDomain::PlaintextCas,
        StorageRootIdentifier::OwnedCiphertext => StorageBudgetDomain::CiphertextStore,
        StorageRootIdentifier::Configuration
        | StorageRootIdentifier::JobStore
        | StorageRootIdentifier::LogsAndMetrics
        | StorageRootIdentifier::Temporary => StorageBudgetDomain::TransactionalMetadata,
    }
}

pub(super) fn project_fresh_acceptance(
    plan_params: StoragePlanParams,
    idempotency_scope: IdempotencyScopeKind,
    input: &StorageInput,
) -> FreshInputAcceptanceProjection {
    match input {
        StorageInput::Transaction(tx_inputs) => {
            let tx_form = tx_inputs.request().form();
            let table_schema_form = match plan_params.operation_plan() {
                StorageStageOperationPlan::Transaction {
                    expected_table_schema,
                    ..
                } => expected_table_schema,
                StorageStageOperationPlan::Checkpoint { .. } => tx_form.table_schema(),
            };
            FreshInputAcceptanceProjection {
                input_forms: StorageInputForms::Transaction(StorageTransactionInputForms {
                    table_schema_form,
                    transaction_request_form: tx_form,
                    expected_budget_domain: None,
                    expected_commitment_scheme: None,
                    expected_locator_kind: None,
                    expected_principal_id_form: None,
                    expected_entitlement_id_form: None,
                    idempotency_scope: Some(idempotency_scope),
                }),
                primary_request_slot: StorageInputSlot::TransactionRequestSlot,
                failure_scope: StorageFailureScope::Transaction(tx_form),
            }
        }
        StorageInput::Checkpoint(cp_inputs) => {
            let cp_form = cp_inputs.request.form();
            let migration_ticket_form =
                cp_inputs
                    .migration_ticket
                    .as_ref()
                    .map(|ticket| StorageMigrationTicketSlotForm {
                        ticket_checkpoint_form: ticket.checkpoint_form(),
                        single_use_form: ticket.single_use_form_descriptor(),
                    });
            FreshInputAcceptanceProjection {
                input_forms: StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                    checkpoint_request_form: cp_form,
                    migration_ticket_form,
                    idempotency_scope: Some(idempotency_scope),
                }),
                primary_request_slot: StorageInputSlot::CheckpointRequestSlot,
                failure_scope: StorageFailureScope::Checkpoint(cp_form),
            }
        }
    }
}

pub(super) fn project_resume_acceptance(
    plan_params: StoragePlanParams,
    idempotency_scope: IdempotencyScopeKind,
) -> ResumePlanAcceptanceProjection {
    match plan_params.operation_plan() {
        StorageStageOperationPlan::Transaction {
            expected_table_schema,
            required_mode,
            requires_fencing_token,
            ..
        } => {
            let tx_form = project_plan_transaction_form(
                expected_table_schema,
                required_mode,
                requires_fencing_token,
            );
            ResumePlanAcceptanceProjection {
                input_forms: StorageInputForms::Transaction(StorageTransactionInputForms {
                    table_schema_form: expected_table_schema,
                    transaction_request_form: tx_form,
                    expected_budget_domain: None,
                    expected_commitment_scheme: None,
                    expected_locator_kind: None,
                    expected_principal_id_form: None,
                    expected_entitlement_id_form: None,
                    idempotency_scope: Some(idempotency_scope),
                }),
                operation_form: StorageFailedOperationForm::Transaction(tx_form),
                primary_plan_slot: StorageInputSlot::TransactionRequestSlot,
                failure_scope: StorageFailureScope::Transaction(tx_form),
                mutates_state: required_mode.mutates_state(),
            }
        }
        StorageStageOperationPlan::Checkpoint {
            target_store_root,
            operation_kind,
            source_or_active_version,
            target_version,
        } => {
            let cp_form = project_plan_checkpoint_form(
                target_store_root,
                operation_kind,
                source_or_active_version,
                target_version,
            );
            let migration_ticket_form = cp_form.single_use_ticket_form().map(|single_use_form| {
                StorageMigrationTicketSlotForm {
                    ticket_checkpoint_form: cp_form,
                    single_use_form,
                }
            });
            ResumePlanAcceptanceProjection {
                input_forms: StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                    checkpoint_request_form: cp_form,
                    migration_ticket_form,
                    idempotency_scope: Some(idempotency_scope),
                }),
                operation_form: StorageFailedOperationForm::Checkpoint(cp_form),
                primary_plan_slot: StorageInputSlot::CheckpointRequestSlot,
                failure_scope: StorageFailureScope::Checkpoint(cp_form),
                mutates_state: operation_kind.mutates_state(),
            }
        }
    }
}
