//! Slot-label projection, secret-free [`std::fmt::Display`] formatting, and [`std::error::Error`] implementation
//! for [`StorageCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::StorageCrashRepetitionBehavior;

use super::interface::{
    STORAGE_STAGE_PLAN_SLOT_LABEL, StorageCompositionRefusal, StorageCompositionRefusalReason,
};

impl StorageCompositionRefusal {
    /// Renders the canonical boundary slot label (`StorageInputSlot::name` when `Some`, or
    /// [`STORAGE_STAGE_PLAN_SLOT_LABEL`] when `None`).
    #[must_use]
    pub const fn expected_slot_name(&self) -> &'static str {
        match self.refused_slot {
            Some(slot) => slot.name(),
            None => STORAGE_STAGE_PLAN_SLOT_LABEL,
        }
    }
}

impl Error for StorageCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for StorageCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "storage composition refusal on member {} slot {}: ",
            self.member_id.name(),
            self.expected_slot_name()
        )?;
        match self.reason {
            StorageCompositionRefusalReason::OperationDomainMismatch {
                expected_domain,
                actual_domain,
            } => write!(
                f,
                "operation domain mismatch (expected {}, got {})",
                expected_domain.name(),
                actual_domain.name()
            ),
            StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope => write!(
                f,
                "disallowed run-level idempotency scope {}",
                IdempotencyScopeKind::SagaRun.name()
            ),
            StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation,
            } => write!(
                f,
                "declaration omits required cross-slot relation {}",
                required_relation.name()
            ),
            StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition => write!(
                f,
                "state-mutating stage cannot run on {} storage declaration",
                StorageCrashRepetitionBehavior::ReadOnlyIdempotent.name()
            ),
            StorageCompositionRefusalReason::StoreRootOutOfScope { store_root } => write!(
                f,
                "store root {} lies outside scoped_store_roots",
                store_root.name()
            ),
            StorageCompositionRefusalReason::TableSchemaDisagreesWithPlan {
                expected_table_schema,
                actual_table_schema,
            } => write!(
                f,
                "table schema {} disagrees with stage plan {}",
                actual_table_schema.name(),
                expected_table_schema.name()
            ),
            StorageCompositionRefusalReason::UnacceptedTableSchemaForm { table_schema } => write!(
                f,
                "table schema {} is not accepted by member declaration",
                table_schema.name()
            ),
            StorageCompositionRefusalReason::BudgetDomainDisagreesWithExpectation {
                table_schema,
                expected_budget_domain,
                actual_budget_domain,
            } => write!(
                f,
                "table schema {} budget domain {} disagrees with expected {}",
                table_schema.name(),
                actual_budget_domain.name(),
                expected_budget_domain.name()
            ),
            StorageCompositionRefusalReason::CommitmentSchemeDisagreesWithExpectation {
                table_schema,
                expected_scheme,
                actual_scheme,
            } => {
                let actual = match actual_scheme {
                    Some(scheme) => scheme.name(),
                    None => "none",
                };
                write!(
                    f,
                    "table schema {} commitment scheme {} disagrees with expected {}",
                    table_schema.name(),
                    actual,
                    expected_scheme.name()
                )
            }
            StorageCompositionRefusalReason::LocatorKindDisagreesWithExpectation {
                table_schema,
                expected_locator_kind,
                actual_locator_kind,
            } => {
                let actual = match actual_locator_kind {
                    Some(kind) => kind.name(),
                    None => "none",
                };
                write!(
                    f,
                    "table schema {} locator kind {} disagrees with expected {}",
                    table_schema.name(),
                    actual,
                    expected_locator_kind.name()
                )
            }
            StorageCompositionRefusalReason::PrincipalIdFormDisagreesWithExpectation {
                table_schema,
                expected_principal_id_form,
                actual_principal_id_form,
            } => {
                let actual = match actual_principal_id_form {
                    Some(form) => form.name(),
                    None => "none",
                };
                write!(
                    f,
                    "table schema {} principal_id form {} disagrees with expected {}",
                    table_schema.name(),
                    actual,
                    expected_principal_id_form.name()
                )
            }
            StorageCompositionRefusalReason::EntitlementIdFormDisagreesWithExpectation {
                table_schema,
                expected_entitlement_id_form,
                actual_entitlement_id_form,
            } => {
                let actual = match actual_entitlement_id_form {
                    Some(form) => form.name(),
                    None => "none",
                };
                write!(
                    f,
                    "table schema {} entitlement_id form {} disagrees with expected {}",
                    table_schema.name(),
                    actual,
                    expected_entitlement_id_form.name()
                )
            }
            StorageCompositionRefusalReason::BatchOperationsExceedMemberLimit {
                requested_max_operations,
                member_max_operations,
            } => write!(
                f,
                "requested max_batch_operations {requested_max_operations} exceeds member limit {member_max_operations}"
            ),
            StorageCompositionRefusalReason::TransactionTableSchemaCrossSlotConflict {
                table_schema_slot,
                transaction_table_schema,
            } => write!(
                f,
                "transaction request table schema {} conflicts with table_schema_slot {}",
                transaction_table_schema.name(),
                table_schema_slot.name()
            ),
            StorageCompositionRefusalReason::TransactionModeDisagreesWithPlan {
                required_mode,
                actual_mode,
            } => write!(
                f,
                "transaction mode {} disagrees with stage plan {}",
                actual_mode.name(),
                required_mode.name()
            ),
            StorageCompositionRefusalReason::TransactionFencingDisagreesWithPlan {
                required_fencing_token,
                actual_fencing_token,
            } => write!(
                f,
                "transaction fencing requirement {actual_fencing_token} disagrees with stage plan {required_fencing_token}"
            ),
            StorageCompositionRefusalReason::UnacceptedTransactionForm { transaction_form } => {
                write!(
                    f,
                    "transaction form {} is not accepted by member declaration",
                    transaction_form.name()
                )
            }
            StorageCompositionRefusalReason::CheckpointDisagreesWithPlan {
                expected_store_root,
                expected_operation,
                expected_source_version,
                expected_target_version,
                actual_checkpoint_form,
            } => write!(
                f,
                "checkpoint form {} disagrees with stage plan ({}, {}, {} -> {})",
                actual_checkpoint_form.name(),
                expected_store_root.name(),
                expected_operation.name(),
                expected_source_version.name(),
                expected_target_version.name()
            ),
            StorageCompositionRefusalReason::UnacceptedCheckpointForm { checkpoint_form } => {
                write!(
                    f,
                    "checkpoint form {} is not accepted by member declaration",
                    checkpoint_form.name()
                )
            }
            StorageCompositionRefusalReason::SecretBearingSlotRefused {
                slot,
                secret_form,
                custody_class,
            } => write!(
                f,
                "secret-bearing descriptor {secret_form} ({}) refused on {}",
                custody_class.name(),
                slot.name()
            ),
            StorageCompositionRefusalReason::UnexpectedMigrationTicketSlot {
                checkpoint_form,
                unexpected_ticket_form,
            } => write!(
                f,
                "non-migration checkpoint {} refused unexpected migration ticket ({}, {})",
                checkpoint_form.name(),
                unexpected_ticket_form.ticket_checkpoint_form.name(),
                unexpected_ticket_form.single_use_form
            ),
            StorageCompositionRefusalReason::MissingMigrationTicketSlot {
                checkpoint_form,
                expected_single_use_form,
            } => write!(
                f,
                "migration checkpoint {} requires single-use ticket {}",
                checkpoint_form.name(),
                expected_single_use_form
            ),
            StorageCompositionRefusalReason::MigrationTicketCrossSlotConflict {
                expected_checkpoint_form,
                expected_single_use_form,
                actual_ticket_form,
            } => write!(
                f,
                "migration ticket ({}, {}) conflicts with expected ({}, {})",
                actual_ticket_form.ticket_checkpoint_form.name(),
                actual_ticket_form.single_use_form,
                expected_checkpoint_form.name(),
                expected_single_use_form
            ),
        }
    }
}
