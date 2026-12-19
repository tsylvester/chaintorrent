//! Span metadata projection, acceptance form projection, budget-domain projection, and secret-free `tracing`
//! telemetry helpers for [`super::InMemoryStoragePort`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::acceptance::{
    StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageOperationDomain, StorageTransactionInputForms,
};
use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointForm, StorageCheckpointOperationKind, StorageIdentifier,
    StorageInputSlot, StoragePlanParams, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionMode,
};
use crate::error::{
    StorageFailedOperationForm, StorageFailureScope, StorageRefusalKind, StorageSingleUseInput,
};
use crate::port::{StorageInput, StorageInvocationEnvelope, StoragePortReturn};

use super::interface::{
    BoundReachedEvent, FreshInputAcceptanceProjection, ResumePlanAcceptanceProjection,
    SubstituteInvokeTelemetry, SubstituteSpanMetadata, SubstituteTimer,
};

const LOWER_HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4_u8);
        let lo = usize::from(byte & 0x0F_u8);
        out.push(char::from(LOWER_HEX_DIGITS[hi]));
        out.push(char::from(LOWER_HEX_DIGITS[lo]));
    }
    out
}

impl SubstituteTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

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

pub(super) const fn project_substitute_span_metadata(
    plan_params: StoragePlanParams,
    envelope: &StorageInvocationEnvelope,
) -> SubstituteSpanMetadata {
    match envelope {
        StorageInvocationEnvelope::Fresh(StorageInput::Transaction(tx_inputs)) => {
            let tx_form = tx_inputs.request().form();
            let schema = tx_form.table_schema();
            SubstituteSpanMetadata {
                operation_domain: StorageOperationDomain::Transaction,
                store_root: schema.store_root(),
                table_schema: Some(schema),
                failure_scope: StorageFailureScope::Transaction(tx_form),
            }
        }
        StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(cp_inputs)) => {
            let cp_form = cp_inputs.request.form();
            SubstituteSpanMetadata {
                operation_domain: StorageOperationDomain::Checkpoint,
                store_root: cp_form.store_root(),
                table_schema: None,
                failure_scope: StorageFailureScope::Checkpoint(cp_form),
            }
        }
        StorageInvocationEnvelope::ResumeByKey => match plan_params.operation_plan() {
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
                SubstituteSpanMetadata {
                    operation_domain: StorageOperationDomain::Transaction,
                    store_root: expected_table_schema.store_root(),
                    table_schema: Some(expected_table_schema),
                    failure_scope: StorageFailureScope::Transaction(tx_form),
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
                SubstituteSpanMetadata {
                    operation_domain: StorageOperationDomain::Checkpoint,
                    store_root: target_store_root,
                    table_schema: None,
                    failure_scope: StorageFailureScope::Checkpoint(cp_form),
                }
            }
        },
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

pub(super) fn emit_substitute_telemetry(
    member_id: StorageIdentifier,
    outcome: &StoragePortReturn,
    telemetry: SubstituteInvokeTelemetry,
) {
    match telemetry.bound_reached {
        Some(BoundReachedEvent::BatchOperations {
            actual_count,
            max_batch_operations,
        }) => {
            tracing::warn!(
                setting = "max_batch_operations",
                actual_count = actual_count,
                max_batch_operations = max_batch_operations,
                member = member_id.name(),
                "storage_port.in_memory_substitute bound reached"
            );
        }
        Some(BoundReachedEvent::BudgetQuota { budget_domain }) => {
            tracing::warn!(
                setting = "budget_domain_quota",
                budget_domain = budget_domain.name(),
                member = member_id.name(),
                "storage_port.in_memory_substitute budget quota bound reached"
            );
        }
        None => {}
    }

    let table_schema_name = telemetry
        .metadata
        .table_schema
        .map(StorageTableSchemaForm::name);
    match outcome {
        Ok(_) => {
            tracing::info!(
                outcome = "ok",
                is_replay = telemetry.is_replay,
                duration_micros = telemetry.duration_micros,
                member = member_id.name(),
                operation_domain = telemetry.metadata.operation_domain.name(),
                store_root = telemetry.metadata.store_root.name(),
                table_schema = ?table_schema_name,
                "storage_port.in_memory_substitute completed"
            );
        }
        Err(error) => {
            let refusal_kind_name = error.refusal_kind().map(StorageRefusalKind::name);
            let refusal_detail_text = error.refusal_detail().map(ToString::to_string);
            let unconsumed_descriptors: Vec<_> = error
                .unconsumed_single_use_inputs()
                .iter()
                .map(StorageSingleUseInput::descriptor)
                .collect();
            tracing::warn!(
                outcome = "err",
                is_replay = telemetry.is_replay,
                duration_micros = telemetry.duration_micros,
                member = member_id.name(),
                operation_domain = telemetry.metadata.operation_domain.name(),
                store_root = telemetry.metadata.store_root.name(),
                table_schema = ?table_schema_name,
                disposition = error.disposition().name(),
                refusal_kind = ?refusal_kind_name,
                refusal_detail = ?refusal_detail_text,
                unconsumed_single_use = ?unconsumed_descriptors,
                "storage_port.in_memory_substitute failed"
            );
        }
    }
}
