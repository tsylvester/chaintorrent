//! Common stage-level, transaction-stage, and checkpoint-stage acceptance evaluation helpers for [`super::accept_storage_forms`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointResultForm, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclaration, StorageInputSlot, StorageRootIdentifier,
    StorageTransactionResultForm,
};

use super::interface::{
    ADMITTED_STORAGE_IDEMPOTENCY_SCOPES, InternalCheckpointStagePlan, InternalStageInvariantReturn,
    InternalTransactionStagePlan, StorageAcceptanceReturn, StorageAcceptedCheckpointForms,
    StorageAcceptedForms, StorageAcceptedTransactionForms, StorageCheckpointInputForms,
    StorageCompositionRefusal, StorageCompositionRefusalReason, StorageInputForms,
    StorageTransactionInputForms,
};

pub(super) fn validate_common_stage_invariants(
    declaration: &StorageDeclaration,
    input_forms: StorageInputForms,
) -> InternalStageInvariantReturn {
    let member_id = declaration.member_id();
    match input_forms.idempotency_scope() {
        Some(IdempotencyScopeKind::SagaRun) => {
            return Err(StorageCompositionRefusal {
                member_id,
                refused_slot: None,
                reason: StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope,
            });
        }
        None
        | Some(
            IdempotencyScopeKind::StageExecution
            | IdempotencyScopeKind::InnerFamilyCall
            | IdempotencyScopeKind::SagaCompensation
            | IdempotencyScopeKind::SagaFinalizer,
        ) => {}
    }

    if !declaration
        .cross_slot_relations()
        .contains(&StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation: StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
            },
        });
    }

    Ok(())
}

pub(super) fn accept_transaction_forms(
    declaration: &StorageDeclaration,
    plan: InternalTransactionStagePlan,
    tx_inputs: StorageTransactionInputForms,
) -> StorageAcceptanceReturn {
    let member_id = declaration.member_id();
    let table_schema = tx_inputs.table_schema_form;

    if table_schema != plan.expected_table_schema {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::TableSchemaDisagreesWithPlan {
                expected_table_schema: plan.expected_table_schema,
                actual_table_schema: table_schema,
            },
        });
    }

    let store_root = table_schema.store_root();
    if !declaration.scoped_store_roots().contains(&store_root) {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::StoreRootOutOfScope { store_root },
        });
    }

    if !table_schema.schema_version().is_within_retained_range(
        declaration.min_retained_schema_version(),
        declaration.max_supported_schema_version(),
    ) || !declaration.accepted_table_schemas().contains(&table_schema)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::UnacceptedTableSchemaForm { table_schema },
        });
    }

    if !declaration
        .cross_slot_relations()
        .contains(&StorageCrossSlotRelation::TransactionOperationsMatchTableSchema)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation: StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
            },
        });
    }

    let budget_domain = table_schema.budget_domain();
    match budget_domain {
        StorageBudgetDomain::PlaintextCas | StorageBudgetDomain::CiphertextStore => {
            if !declaration
                .cross_slot_relations()
                .contains(&StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets)
            {
                return Err(StorageCompositionRefusal {
                    member_id,
                    refused_slot: None,
                    reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                        required_relation:
                            StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
                    },
                });
            }
        }
        StorageBudgetDomain::TransactionalMetadata => {}
    }

    if let Some(expected_budget_domain) = tx_inputs.expected_budget_domain
        && budget_domain != expected_budget_domain
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::BudgetDomainDisagreesWithExpectation {
                table_schema,
                expected_budget_domain,
                actual_budget_domain: budget_domain,
            },
        });
    }

    let commitment_scheme_id = table_schema.commitment_scheme_id();
    if let Some(expected_scheme) = tx_inputs.expected_commitment_scheme
        && commitment_scheme_id != Some(expected_scheme)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::CommitmentSchemeDisagreesWithExpectation {
                table_schema,
                expected_scheme,
                actual_scheme: commitment_scheme_id,
            },
        });
    }

    let locator_kind = table_schema.locator_kind();
    if let Some(expected_locator_kind) = tx_inputs.expected_locator_kind
        && locator_kind != Some(expected_locator_kind)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::LocatorKindDisagreesWithExpectation {
                table_schema,
                expected_locator_kind,
                actual_locator_kind: locator_kind,
            },
        });
    }

    let principal_id_form = table_schema.principal_id_form();
    if let Some(expected_principal_id_form) = tx_inputs.expected_principal_id_form
        && principal_id_form != Some(expected_principal_id_form)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::PrincipalIdFormDisagreesWithExpectation {
                table_schema,
                expected_principal_id_form,
                actual_principal_id_form: principal_id_form,
            },
        });
    }

    let entitlement_id_form = table_schema.entitlement_id_form();
    if let Some(expected_entitlement_id_form) = tx_inputs.expected_entitlement_id_form
        && entitlement_id_form != Some(expected_entitlement_id_form)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::EntitlementIdFormDisagreesWithExpectation {
                table_schema,
                expected_entitlement_id_form,
                actual_entitlement_id_form: entitlement_id_form,
            },
        });
    }

    if plan.required_mode.mutates_state()
        && declaration.crash_repetition() == StorageCrashRepetitionBehavior::ReadOnlyIdempotent
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition,
        });
    }

    let member_max_operations = declaration.max_operations_per_transaction();
    if plan.max_batch_operations == 0 || plan.max_batch_operations > member_max_operations {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::BatchOperationsExceedMemberLimit {
                requested_max_operations: plan.max_batch_operations,
                member_max_operations,
            },
        });
    }

    let request_form = tx_inputs.transaction_request_form;
    if request_form.table_schema() != table_schema {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::TransactionTableSchemaCrossSlotConflict {
                table_schema_slot: table_schema,
                transaction_table_schema: request_form.table_schema(),
            },
        });
    }

    if request_form.mode() != plan.required_mode {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::TransactionModeDisagreesWithPlan {
                required_mode: plan.required_mode,
                actual_mode: request_form.mode(),
            },
        });
    }

    if request_form.requires_fencing_token() != plan.requires_fencing_token {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::TransactionFencingDisagreesWithPlan {
                required_fencing_token: plan.requires_fencing_token,
                actual_fencing_token: request_form.requires_fencing_token(),
            },
        });
    }

    if !declaration
        .accepted_transaction_forms()
        .contains(&request_form)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::UnacceptedTransactionForm {
                transaction_form: request_form,
            },
        });
    }

    let result_form = StorageTransactionResultForm::from_request_form(request_form);
    Ok(StorageAcceptedForms::Transaction(
        StorageAcceptedTransactionForms {
            member_id,
            store_root,
            budget_domain,
            table_schema_form: table_schema,
            request_form,
            result_form,
            isolation_level: request_form.isolation_level(),
            requires_fencing_token: plan.requires_fencing_token,
            max_batch_operations: plan.max_batch_operations,
            commitment_scheme_id,
            locator_kind,
            principal_id_form,
            entitlement_id_form,
            admitted_idempotency_scopes: &ADMITTED_STORAGE_IDEMPOTENCY_SCOPES,
            inheritance_rules: result_form.inherited_input_fields(),
            inner_backing: declaration.inner_backing(),
            performs_irreversible_effect: declaration.performs_irreversible_effect(),
            finality_mode: declaration.finality_mode(),
            crash_repetition: declaration.crash_repetition(),
            can_raise_post_admission_refusal: declaration.can_raise_post_admission_refusal(),
            refusal_can_follow_own_effect: declaration.refusal_can_follow_own_effect(),
        },
    ))
}

pub(super) fn accept_checkpoint_forms(
    declaration: &StorageDeclaration,
    plan: InternalCheckpointStagePlan,
    cp_inputs: StorageCheckpointInputForms,
) -> StorageAcceptanceReturn {
    let member_id = declaration.member_id();
    let request_form = cp_inputs.checkpoint_request_form;

    if request_form.store_root() != plan.target_store_root
        || request_form.operation_kind() != plan.operation_kind
        || request_form.source_or_active_version() != plan.source_or_active_version
        || request_form.target_version() != plan.target_version
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::CheckpointDisagreesWithPlan {
                expected_store_root: plan.target_store_root,
                expected_operation: plan.operation_kind,
                expected_source_version: plan.source_or_active_version,
                expected_target_version: plan.target_version,
                actual_checkpoint_form: request_form,
            },
        });
    }

    if !declaration
        .scoped_store_roots()
        .contains(&plan.target_store_root)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::StoreRootOutOfScope {
                store_root: plan.target_store_root,
            },
        });
    }

    if !declaration
        .cross_slot_relations()
        .contains(&StorageCrossSlotRelation::CheckpointTablesWithinRetainedSchemaRange)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation:
                    StorageCrossSlotRelation::CheckpointTablesWithinRetainedSchemaRange,
            },
        });
    }

    match plan.target_store_root {
        StorageRootIdentifier::PlaintextCas | StorageRootIdentifier::OwnedCiphertext => {
            if !declaration
                .cross_slot_relations()
                .contains(&StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets)
            {
                return Err(StorageCompositionRefusal {
                    member_id,
                    refused_slot: None,
                    reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                        required_relation:
                            StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
                    },
                });
            }
        }
        StorageRootIdentifier::Configuration
        | StorageRootIdentifier::JobStore
        | StorageRootIdentifier::LogsAndMetrics
        | StorageRootIdentifier::Temporary => {}
    }

    if request_form.requires_single_use_ticket()
        && !declaration
            .cross_slot_relations()
            .contains(&StorageCrossSlotRelation::MigrationTicketMatchesCheckpointForm)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation: StorageCrossSlotRelation::MigrationTicketMatchesCheckpointForm,
            },
        });
    }

    if request_form.mutates_state()
        && declaration.crash_repetition() == StorageCrashRepetitionBehavior::ReadOnlyIdempotent
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition,
        });
    }

    if !plan.source_or_active_version.is_within_retained_range(
        declaration.min_retained_schema_version(),
        declaration.max_supported_schema_version(),
    ) || !plan.target_version.is_within_retained_range(
        declaration.min_retained_schema_version(),
        declaration.max_supported_schema_version(),
    ) || !declaration
        .accepted_checkpoint_forms()
        .contains(&request_form)
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::UnacceptedCheckpointForm {
                checkpoint_form: request_form,
            },
        });
    }

    if let Some(ticket_slot) = cp_inputs.migration_ticket_form
        && let Some(secret_form) = ticket_slot.single_use_form.secret_form()
    {
        return Err(StorageCompositionRefusal {
            member_id,
            refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
            reason: StorageCompositionRefusalReason::SecretBearingSlotRefused {
                slot: StorageInputSlot::MigrationTicketSlot,
                secret_form,
                custody_class: secret_form.custody_class(),
            },
        });
    }

    let migration_ticket_single_use_form = match (
        request_form.single_use_ticket_form(),
        cp_inputs.migration_ticket_form,
    ) {
        (None, Some(ticket_slot)) => {
            return Err(StorageCompositionRefusal {
                member_id,
                refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
                reason: StorageCompositionRefusalReason::UnexpectedMigrationTicketSlot {
                    checkpoint_form: request_form,
                    unexpected_ticket_form: ticket_slot,
                },
            });
        }
        (Some(expected_single_use_form), None) => {
            return Err(StorageCompositionRefusal {
                member_id,
                refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
                reason: StorageCompositionRefusalReason::MissingMigrationTicketSlot {
                    checkpoint_form: request_form,
                    expected_single_use_form,
                },
            });
        }
        (Some(expected_single_use_form), Some(ticket_slot)) => {
            if ticket_slot.ticket_checkpoint_form != request_form
                || ticket_slot.single_use_form != expected_single_use_form
            {
                return Err(StorageCompositionRefusal {
                    member_id,
                    refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
                    reason: StorageCompositionRefusalReason::MigrationTicketCrossSlotConflict {
                        expected_checkpoint_form: request_form,
                        expected_single_use_form,
                        actual_ticket_form: ticket_slot,
                    },
                });
            }
            Some(expected_single_use_form)
        }
        (None, None) => None,
    };

    let result_form = StorageCheckpointResultForm::from_request_form(request_form);
    let mut scoped_table_schema_count: u16 = 0;
    for schema in declaration.accepted_table_schemas() {
        if schema.store_root() == plan.target_store_root
            && schema.schema_version() == plan.source_or_active_version
        {
            scoped_table_schema_count = scoped_table_schema_count.saturating_add(1);
        }
    }

    Ok(StorageAcceptedForms::Checkpoint(
        StorageAcceptedCheckpointForms {
            member_id,
            store_root: plan.target_store_root,
            request_form,
            migration_ticket_single_use_form,
            consumes_single_use_migration_ticket: request_form.requires_single_use_ticket(),
            result_form,
            operation_kind: plan.operation_kind,
            source_or_active_version: plan.source_or_active_version,
            target_version: plan.target_version,
            mutates_state: request_form.mutates_state(),
            scoped_table_schema_count,
            admitted_idempotency_scopes: &ADMITTED_STORAGE_IDEMPOTENCY_SCOPES,
            inheritance_rules: result_form.inherited_input_fields(),
            inner_backing: declaration.inner_backing(),
            performs_irreversible_effect: declaration.performs_irreversible_effect(),
            finality_mode: declaration.finality_mode(),
            crash_repetition: declaration.crash_repetition(),
            can_raise_post_admission_refusal: declaration.can_raise_post_admission_refusal(),
            refusal_can_follow_own_effect: declaration.refusal_can_follow_own_effect(),
        },
    ))
}
