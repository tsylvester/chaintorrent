//! Unit tests for transaction crash-repetition, batch ceiling, `TransactionRequestSlot` conflicts/unaccepted forms,
//! and admitted output projections in [`super::accept_storage_forms`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::EntitlementIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, StorageBudgetDomain, StorageCheckpointForm,
    StorageCrashRepetitionBehavior, StorageDeclarationConstructorParamsOverrides,
    StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StorageInputSlot,
    StorageIsolationLevel, StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionMode, StorageTransactionResultForm,
    build_storage_declaration, build_storage_plan_params,
};

use super::{
    ADMITTED_STORAGE_IDEMPOTENCY_SCOPES, StorageAcceptanceDeps, StorageAcceptanceParamsOverrides,
    StorageAcceptancePayloadOverrides, StorageAcceptedForms, StorageAcceptedTransactionForms,
    StorageCompositionRefusal, StorageCompositionRefusalReason, StorageInputForms,
    StorageTransactionInputFormsOverrides, accept_storage_forms, build_storage_acceptance_params,
    build_storage_acceptance_payload, build_storage_transaction_input_forms,
};

/// Covers: XA-03, BRANCH-ACCEPT-TX-MUTATING-STAGE-ON-READ-ONLY-CRASH-REPETITION
/// Contract: accept_storage_forms refuses ReadWriteAtomic stage plans against a ReadOnlyIdempotent declaration while admitting ReadOnlySnapshot plans on the same declaration.
/// Arrange: ReadOnlyIdempotent StorageDeclaration accepting Jobs ReadSnapshot and VerifyCheckpoint forms, paired with both ReadWriteAtomic and ReadOnlySnapshot Jobs stage plans.
/// Act: invoke accept_storage_forms on both plans.
/// Assert: ReadWriteAtomic returns Err(MutatingStageOnReadOnlyCrashRepetition) with refused_slot None; ReadOnlySnapshot returns Ok.
#[test]
fn accept_storage_forms_refuses_mutating_transaction_stage_on_read_only_crash_repetition() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let read_only_decl = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([StorageTransactionForm::ReadSnapshot {
            table_schema: jobs_schema,
        }])),
        accepted_checkpoint_forms: Some(BTreeSet::from([
            StorageCheckpointForm::VerifyCheckpoint {
                store_root: StorageRootIdentifier::JobStore,
                schema_version: StorageSchemaVersion::V1,
            },
        ])),
        performs_irreversible_effect: Some(false),
        finality_mode: Some(None),
        crash_repetition: Some(StorageCrashRepetitionBehavior::ReadOnlyIdempotent),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let read_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadOnlySnapshot,
                    requires_fencing_token: false,
                    max_batch_operations: 4,
                }),
            },
        )),
    });

    // Act
    let mutating_outcome = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default()),
        build_storage_acceptance_payload(
            &read_only_decl,
            StorageAcceptancePayloadOverrides::default(),
        ),
    );
    let snapshot_outcome = accept_storage_forms(
        &StorageAcceptanceDeps,
        read_params,
        build_storage_acceptance_payload(
            &read_only_decl,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        transaction_request_form: Some(StorageTransactionForm::ReadSnapshot {
                            table_schema: jobs_schema,
                        }),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        mutating_outcome,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition,
        })
    );
    assert!(snapshot_outcome.is_ok());
} // accept_storage_forms_refuses_mutating_transaction_stage_on_read_only_crash_repetition

/// Covers: XA-03, BRANCH-ACCEPT-TX-BATCH-EXCEEDS-MEMBER-LIMIT
/// Contract: accept_storage_forms refuses stage max_batch_operations exceeding payload.declaration.max_operations_per_transaction().
/// Arrange: StorageDeclaration capped at max_operations_per_transaction = 4 and stage plans requesting max_batch_operations = 8 and 4.
/// Act: invoke accept_storage_forms on both max_batch_operations = 8 and max_batch_operations = 4.
/// Assert: 8 returns Err(BatchOperationsExceedMemberLimit { requested_max_operations: 8, member_max_operations: 4 }) with refused_slot None; 4 returns Ok.
#[test]
fn accept_storage_forms_refuses_transaction_batch_ceiling_exceeding_member_limit() {
    // Arrange
    let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        max_operations_per_transaction: Some(4),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let over_limit_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: StorageTableSchemaForm::Jobs {
                        schema_version: StorageSchemaVersion::V1,
                    },
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 8,
                }),
            },
        )),
    });
    let at_limit_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: StorageTableSchemaForm::Jobs {
                        schema_version: StorageSchemaVersion::V1,
                    },
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 4,
                }),
            },
        )),
    });

    // Act
    let refused = accept_storage_forms(
        &StorageAcceptanceDeps,
        over_limit_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides::default(),
        ),
    );
    let admitted = accept_storage_forms(
        &StorageAcceptanceDeps,
        at_limit_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        refused,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::BatchOperationsExceedMemberLimit {
                requested_max_operations: 8,
                member_max_operations: 4,
            },
        })
    );
    assert!(admitted.is_ok());
} // accept_storage_forms_refuses_transaction_batch_ceiling_exceeding_member_limit

/// Covers: XA-03, BRANCH-ACCEPT-TX-CROSS-SLOT-TABLE-SCHEMA-CONFLICT, BRANCH-ACCEPT-TX-MODE-OR-FENCING-DISAGREES-WITH-PLAN, BRANCH-ACCEPT-TX-UNACCEPTED-TRANSACTION-FORM
/// Contract: accept_storage_forms refuses TransactionRequestSlot table-schema cross-slot conflicts, mode mismatches (checked before fencing mismatches), fencing mismatches, and unaccepted StorageTransactionForm variants.
/// Arrange: declaration accepting Jobs ReadSnapshot and AtomicWrite (omitting LeaseFencedAtomicWrite), paired with mismatched TransactionRequestSlot table schema, mode, fencing, and unaccepted LeaseFencedAtomicWrite inputs.
/// Act: invoke accept_storage_forms across all four TransactionRequestSlot mismatch cases.
/// Assert: each case returns Err on TransactionRequestSlot with the exact matching refusal reason.
#[test]
fn accept_storage_forms_refuses_transaction_request_slot_conflicts_and_unaccepted_forms() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let health_schema = StorageTableSchemaForm::Health {
        schema_version: StorageSchemaVersion::V1,
    };
    let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        accepted_transaction_forms: Some(BTreeSet::from([
            StorageTransactionForm::ReadSnapshot {
                table_schema: jobs_schema,
            },
            StorageTransactionForm::AtomicWrite {
                table_schema: jobs_schema,
            },
        ])),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let unfenced_write_params =
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default());
    let fenced_write_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: true,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });

    // Act
    let cross_slot_conflict = accept_storage_forms(
        &StorageAcceptanceDeps,
        unfenced_write_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        transaction_request_form: Some(StorageTransactionForm::AtomicWrite {
                            table_schema: health_schema,
                        }),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let mode_checked_before_fencing = accept_storage_forms(
        &StorageAcceptanceDeps,
        fenced_write_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        transaction_request_form: Some(StorageTransactionForm::ReadSnapshot {
                            table_schema: jobs_schema,
                        }),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let fencing_disagreement = accept_storage_forms(
        &StorageAcceptanceDeps,
        fenced_write_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        transaction_request_form: Some(StorageTransactionForm::AtomicWrite {
                            table_schema: jobs_schema,
                        }),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let unaccepted_fenced_form = accept_storage_forms(
        &StorageAcceptanceDeps,
        fenced_write_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        transaction_request_form: Some(
                            StorageTransactionForm::LeaseFencedAtomicWrite {
                                table_schema: jobs_schema,
                            },
                        ),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        cross_slot_conflict,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::TransactionTableSchemaCrossSlotConflict {
                table_schema_slot: jobs_schema,
                transaction_table_schema: health_schema,
            },
        })
    );
    assert_eq!(
        mode_checked_before_fencing,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::TransactionModeDisagreesWithPlan {
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                actual_mode: StorageTransactionMode::ReadOnlySnapshot,
            },
        })
    );
    assert_eq!(
        fencing_disagreement,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::TransactionFencingDisagreesWithPlan {
                required_fencing_token: true,
                actual_fencing_token: false,
            },
        })
    );
    assert_eq!(
        unaccepted_fenced_form,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::UnacceptedTransactionForm {
                transaction_form: StorageTransactionForm::LeaseFencedAtomicWrite {
                    table_schema: jobs_schema,
                },
            },
        })
    );
} // accept_storage_forms_refuses_transaction_request_slot_conflicts_and_unaccepted_forms

/// Covers: IC-05, XA-03, SW-05, BRANCH-ACCEPT-TX-ADMITTED
/// Contract: accept_storage_forms computes StorageAcceptedTransactionForms with output result forms, inheritance rules, SW-05 budget/scheme/locator projections, and declaration finality metadata.
/// Arrange: default StorageDeclaration with refusal_can_follow_own_effect = true, tested on a ReadSnapshot CasIndex stage and a LeaseFencedAtomicWrite Entitlements stage.
/// Act: invoke accept_storage_forms on both admitted transaction stages.
/// Assert: both return Ok(StorageAcceptedForms::Transaction(...)) matching independent literal output form projections.
#[test]
fn accept_storage_forms_admits_matching_transaction_forms_and_computes_output_projections() {
    // Arrange
    let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        refusal_can_follow_own_effect: Some(true),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_req = StorageTransactionForm::ReadSnapshot {
        table_schema: cas_schema,
    };
    let cas_res = StorageTransactionResultForm::SnapshotRecords {
        table_schema: cas_schema,
    };
    let ent_schema = StorageTableSchemaForm::Entitlements {
        schema_version: StorageSchemaVersion::V1,
        entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
    };
    let ent_req = StorageTransactionForm::LeaseFencedAtomicWrite {
        table_schema: ent_schema,
    };
    let ent_res = StorageTransactionResultForm::CommittedWriteReceipt {
        table_schema: ent_schema,
        fenced: true,
    };

    // Act
    let cas_accepted = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Transaction {
                        expected_table_schema: cas_schema,
                        required_mode: StorageTransactionMode::ReadOnlySnapshot,
                        requires_fencing_token: false,
                        max_batch_operations: 6,
                    }),
                },
            )),
        }),
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        table_schema_form: Some(cas_schema),
                        transaction_request_form: Some(cas_req),
                        expected_budget_domain: Some(Some(StorageBudgetDomain::PlaintextCas)),
                        expected_commitment_scheme: Some(Some(
                            CommitmentSchemeId::CtMerkle512_4kV1,
                        )),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let ent_accepted = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Transaction {
                        expected_table_schema: ent_schema,
                        required_mode: StorageTransactionMode::ReadWriteAtomic,
                        requires_fencing_token: true,
                        max_batch_operations: 12,
                    }),
                },
            )),
        }),
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        table_schema_form: Some(ent_schema),
                        transaction_request_form: Some(ent_req),
                        expected_budget_domain: Some(Some(
                            StorageBudgetDomain::TransactionalMetadata,
                        )),
                        expected_entitlement_id_form: Some(Some(
                            EntitlementIdFormDescriptor::ProtocolBytes64,
                        )),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        cas_accepted,
        Ok(StorageAcceptedForms::Transaction(
            StorageAcceptedTransactionForms {
                member_id: StorageIdentifier::Redb,
                store_root: StorageRootIdentifier::PlaintextCas,
                budget_domain: StorageBudgetDomain::PlaintextCas,
                table_schema_form: cas_schema,
                request_form: cas_req,
                result_form: cas_res,
                isolation_level: StorageIsolationLevel::SnapshotSerializable,
                requires_fencing_token: false,
                max_batch_operations: 6,
                commitment_scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                locator_kind: None,
                principal_id_form: None,
                entitlement_id_form: None,
                admitted_idempotency_scopes: &ADMITTED_STORAGE_IDEMPOTENCY_SCOPES,
                inheritance_rules: cas_res.inherited_input_fields(),
                inner_backing: StorageInnerBackingKind::ScopedFilesystem,
                performs_irreversible_effect: true,
                finality_mode: Some(StorageFinalityMode::Compensable),
                crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
                can_raise_post_admission_refusal: true,
                refusal_can_follow_own_effect: true,
            }
        ))
    );
    assert_eq!(
        ent_accepted,
        Ok(StorageAcceptedForms::Transaction(
            StorageAcceptedTransactionForms {
                member_id: StorageIdentifier::Redb,
                store_root: StorageRootIdentifier::Configuration,
                budget_domain: StorageBudgetDomain::TransactionalMetadata,
                table_schema_form: ent_schema,
                request_form: ent_req,
                result_form: ent_res,
                isolation_level: StorageIsolationLevel::SnapshotSerializable,
                requires_fencing_token: true,
                max_batch_operations: 12,
                commitment_scheme_id: None,
                locator_kind: None,
                principal_id_form: None,
                entitlement_id_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                admitted_idempotency_scopes: &ADMITTED_STORAGE_IDEMPOTENCY_SCOPES,
                inheritance_rules: ent_res.inherited_input_fields(),
                inner_backing: StorageInnerBackingKind::ScopedFilesystem,
                performs_irreversible_effect: true,
                finality_mode: Some(StorageFinalityMode::Compensable),
                crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
                can_raise_post_admission_refusal: true,
                refusal_can_follow_own_effect: true,
            }
        ))
    );
} // accept_storage_forms_admits_matching_transaction_forms_and_computes_output_projections
