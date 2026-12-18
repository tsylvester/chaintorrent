//! Implementations of [`StorageRegisteredMember`], [`StorageCallDepsError`], and [`StorageCallDeps`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::acceptance::{
    StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageOperationDomain, StorageTransactionInputForms,
};
use crate::declaration::{
    StorageCheckpointForm, StorageCheckpointOperationKind, StorageIdentifier, StorageInputSlot,
    StoragePlanParams, StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionMode,
};
use crate::error::{
    OptionalStdErrorSource, StorageError, StorageFailureScope, StorageRefusalKind,
    StorageSingleUseInput,
};
use crate::port::{StorageInput, StorageInvocationEnvelope};

use super::interface::{
    CallSpanMetadata, ResumeByKeyPlanProjection, StorageCallDeps, StorageCallDepsConstructorParams,
    StorageCallDepsError, StorageCallDepsTryNewReturn, StorageRegisteredMember, TelemetryTimer,
};

const OPAQUE_PORT_DEBUG_MARKER: &str = "<dyn IStoragePort>";
const LOWER_HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

impl Debug for StorageRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageRegisteredMember")
            .field("declaration", &self.declaration)
            .field("port", &OPAQUE_PORT_DEBUG_MARKER)
            .finish()
    }
}

impl Display for StorageCallDepsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateMemberIdentifier { identifier } => write!(
                f,
                "duplicate storage-port member identifier `{}` in StorageCallDeps::try_new",
                identifier.name()
            ),
        }
    }
}

impl Error for StorageCallDepsError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match self {
            Self::DuplicateMemberIdentifier { .. } => None,
        }
    }
}

impl StorageCallDeps {
    /// Builds a deterministic [`BTreeMap`]-backed collaborator registry indexed strictly by
    /// `entry.declaration.member_id()`, refusing duplicate [`StorageIdentifier`] registrations fail-closed.
    pub fn try_new(params: StorageCallDepsConstructorParams) -> StorageCallDepsTryNewReturn {
        let mut members = BTreeMap::new();
        for entry in params.members {
            let identifier = entry.declaration.member_id();
            if members.contains_key(&identifier) {
                return Err(StorageCallDepsError::DuplicateMemberIdentifier { identifier });
            }
            members.insert(identifier, entry);
        }
        Ok(Self { members })
    }

    /// Looks up the registered [`StorageRegisteredMember`] for `identifier`.
    #[must_use]
    pub fn member(&self, identifier: StorageIdentifier) -> Option<&StorageRegisteredMember> {
        self.members.get(&identifier)
    }

    /// Borrows the deterministic [`BTreeMap`] of registered collaborators in ascending [`StorageIdentifier`] order.
    #[must_use]
    pub const fn members(&self) -> &BTreeMap<StorageIdentifier, StorageRegisteredMember> {
        &self.members
    }

    /// Returns the count of registered `storage-port` collaborators.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Returns `true` when zero `storage-port` collaborators are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

impl Debug for StorageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageCallDeps")
            .field("members", &self.members)
            .finish()
    }
}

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

pub(super) fn project_resume_by_key_plan(
    plan_params: StoragePlanParams,
    idempotency_scope: IdempotencyScopeKind,
) -> ResumeByKeyPlanProjection {
    match plan_params.operation_plan() {
        StorageStageOperationPlan::Transaction {
            expected_table_schema,
            required_mode,
            requires_fencing_token,
            ..
        } => {
            let plan_tx_form = project_plan_transaction_form(
                expected_table_schema,
                required_mode,
                requires_fencing_token,
            );
            ResumeByKeyPlanProjection {
                input_forms: StorageInputForms::Transaction(StorageTransactionInputForms {
                    table_schema_form: expected_table_schema,
                    transaction_request_form: plan_tx_form,
                    expected_budget_domain: None,
                    expected_commitment_scheme: None,
                    expected_locator_kind: None,
                    expected_principal_id_form: None,
                    expected_entitlement_id_form: None,
                    idempotency_scope: Some(idempotency_scope),
                }),
                primary_plan_slot: StorageInputSlot::TransactionRequestSlot,
                failure_scope: StorageFailureScope::Transaction(plan_tx_form),
                mutates_state: required_mode.mutates_state(),
            }
        }
        StorageStageOperationPlan::Checkpoint {
            target_store_root,
            operation_kind,
            source_or_active_version,
            target_version,
        } => {
            let plan_cp_form = project_plan_checkpoint_form(
                target_store_root,
                operation_kind,
                source_or_active_version,
                target_version,
            );
            let migration_ticket_form =
                plan_cp_form
                    .single_use_ticket_form()
                    .map(|single_use_form| StorageMigrationTicketSlotForm {
                        ticket_checkpoint_form: plan_cp_form,
                        single_use_form,
                    });
            ResumeByKeyPlanProjection {
                input_forms: StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                    checkpoint_request_form: plan_cp_form,
                    migration_ticket_form,
                    idempotency_scope: Some(idempotency_scope),
                }),
                primary_plan_slot: StorageInputSlot::CheckpointRequestSlot,
                failure_scope: StorageFailureScope::Checkpoint(plan_cp_form),
                mutates_state: operation_kind.mutates_state(),
            }
        }
    }
}

pub(super) const fn project_call_span_metadata(
    plan_params: StoragePlanParams,
    envelope: &StorageInvocationEnvelope,
) -> CallSpanMetadata {
    match envelope {
        StorageInvocationEnvelope::Fresh(StorageInput::Transaction(tx_inputs)) => {
            let tx_form = tx_inputs.request().form();
            let schema = tx_form.table_schema();
            CallSpanMetadata {
                operation_domain: StorageOperationDomain::Transaction,
                store_root: schema.store_root(),
                table_schema: Some(schema),
                failure_scope: StorageFailureScope::Transaction(tx_form),
            }
        }
        StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(cp_inputs)) => {
            let cp_form = cp_inputs.request.form();
            CallSpanMetadata {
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
                CallSpanMetadata {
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
                CallSpanMetadata {
                    operation_domain: StorageOperationDomain::Checkpoint,
                    store_root: target_store_root,
                    table_schema: None,
                    failure_scope: StorageFailureScope::Checkpoint(cp_form),
                }
            }
        },
    }
}

impl TelemetryTimer {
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

pub(super) fn emit_error_outcome_event(
    identifier: StorageIdentifier,
    metadata: CallSpanMetadata,
    duration_micros: u64,
    error: &StorageError,
) {
    let refusal_kind_name = error.refusal_kind().map(StorageRefusalKind::name);
    let refusal_detail_text = error.refusal_detail().map(ToString::to_string);
    let table_schema_name = metadata.table_schema.map(StorageTableSchemaForm::name);
    let unconsumed_descriptors: Vec<_> = error
        .unconsumed_single_use_inputs()
        .iter()
        .map(StorageSingleUseInput::descriptor)
        .collect();
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        member = identifier.name(),
        operation_domain = metadata.operation_domain.name(),
        store_root = metadata.store_root.name(),
        table_schema = ?table_schema_name,
        disposition = error.disposition().name(),
        refusal_kind = ?refusal_kind_name,
        refusal_detail = ?refusal_detail_text,
        unconsumed_single_use_descriptors = ?unconsumed_descriptors,
        "storage-port family call failed"
    );
}
