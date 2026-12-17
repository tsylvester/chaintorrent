//! Unit tests for [`StorageOperationDomain`], [`StorageInputForms`] and [`StorageAcceptedForms`] projections,
//! closed-set `Ord` ordering, and stage-level domain, idempotency-scope, and zero-secret relation refusals
//! in [`super::accept_storage_forms`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    StorageCheckpointForm, StorageCheckpointOperationKind, StorageCrossSlotRelation,
    StorageDeclarationConstructorParamsOverrides, StorageIdentifier, StorageInputSlot,
    StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, build_storage_declaration,
    build_storage_plan_params,
};

use super::{
    ADMITTED_STORAGE_IDEMPOTENCY_SCOPES, StorageAcceptanceDeps, StorageAcceptanceDepsOverrides,
    StorageAcceptanceFn, StorageAcceptanceParamsOverrides, StorageAcceptancePayloadOverrides,
    StorageAcceptedCheckpointFormsOverrides, StorageAcceptedForms, StorageAcceptedFormsOverrides,
    StorageAcceptedTransactionFormsOverrides, StorageCheckpointInputFormsOverrides,
    StorageCompositionRefusal, StorageCompositionRefusalReason, StorageInputForms,
    StorageInputFormsOverrides, StorageMigrationTicketSlotFormOverrides, StorageOperationDomain,
    StorageTransactionInputFormsOverrides, accept_storage_forms, build_storage_acceptance_deps,
    build_storage_acceptance_params, build_storage_acceptance_payload,
    build_storage_accepted_checkpoint_forms, build_storage_accepted_forms,
    build_storage_accepted_transaction_forms, build_storage_checkpoint_input_forms,
    build_storage_input_forms, build_storage_migration_ticket_slot_form,
    build_storage_transaction_input_forms, mock_accept_storage_forms,
};

/// Covers: XA-03, BRANCH-OPERATION-DOMAIN-SPELLING, BRANCH-OPERATION-DOMAIN-WIRE-CODE
/// Contract: StorageOperationDomain maps Transaction and Checkpoint to canonical spellings ("transaction", "checkpoint") and distinct nonzero wire codes (1_u8, 2_u8).
/// Arrange: StorageOperationDomain::ALL and ADMITTED_STORAGE_IDEMPOTENCY_SCOPES.
/// Act: query name() and wire_code() on every StorageOperationDomain variant and inspect ADMITTED_STORAGE_IDEMPOTENCY_SCOPES.
/// Assert: spellings equal ["transaction", "checkpoint"], wire codes equal [1_u8, 2_u8] reserving 0_u8, and ADMITTED_STORAGE_IDEMPOTENCY_SCOPES excludes SagaRun in strictly ascending order.
#[test]
fn operation_domain_and_admitted_idempotency_scopes_expose_canonical_constants() {
    // Arrange
    let domains = StorageOperationDomain::ALL;
    let scopes = ADMITTED_STORAGE_IDEMPOTENCY_SCOPES;

    // Act
    let spellings = domains.map(StorageOperationDomain::name);
    let wire_codes = domains.map(StorageOperationDomain::wire_code);

    // Assert
    assert_eq!(spellings, ["transaction", "checkpoint"]);
    assert_eq!(wire_codes, [1_u8, 2_u8]);
    assert!(wire_codes.into_iter().all(|code| code != 0_u8));
    assert_eq!(
        scopes,
        [
            IdempotencyScopeKind::StageExecution,
            IdempotencyScopeKind::InnerFamilyCall,
            IdempotencyScopeKind::SagaCompensation,
            IdempotencyScopeKind::SagaFinalizer,
        ]
    );
    assert!(!scopes.contains(&IdempotencyScopeKind::SagaRun));
    assert!(scopes.windows(2).all(|pair| pair[0] < pair[1]));
} // operation_domain_and_admitted_idempotency_scopes_expose_canonical_constants

/// Covers: XA-03, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders StorageOperationDomain::ALL and all closed-set input, output, deps, and params types deterministically by variant and field declaration order.
/// Arrange: ordered instances of StorageOperationDomain, StorageTransactionInputForms, StorageMigrationTicketSlotForm, StorageCheckpointInputForms, StorageInputForms, StorageAcceptedTransactionForms, StorageAcceptedCheckpointForms, StorageAcceptedForms, StorageAcceptanceDeps, and StorageAcceptanceParams.
/// Act: compare adjacent values under Ord and insert into BTreeSet collections.
/// Assert: BTreeSet iteration matches declaration order, wire codes strictly ascend over StorageOperationDomain::ALL, and single-field differences order by that field.
#[test]
fn closed_sets_in_acceptance_order_deterministically_under_ord_and_btreeset() {
    // Arrange
    let tx_early = build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
        table_schema_form: Some(StorageTableSchemaForm::CasIndex {
            schema_version: StorageSchemaVersion::V1,
        }),
        ..StorageTransactionInputFormsOverrides::default()
    });
    let tx_late = build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
        table_schema_form: Some(StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        }),
        ..StorageTransactionInputFormsOverrides::default()
    });
    let ticket_early =
        build_storage_migration_ticket_slot_form(StorageMigrationTicketSlotFormOverrides {
            ticket_checkpoint_form: Some(StorageCheckpointForm::PrepareMigration {
                store_root: StorageRootIdentifier::Configuration,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            }),
            ..StorageMigrationTicketSlotFormOverrides::default()
        });
    let ticket_late =
        build_storage_migration_ticket_slot_form(StorageMigrationTicketSlotFormOverrides {
            ticket_checkpoint_form: Some(StorageCheckpointForm::PrepareMigration {
                store_root: StorageRootIdentifier::JobStore,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            }),
            ..StorageMigrationTicketSlotFormOverrides::default()
        });
    let cp_early = build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
        checkpoint_request_form: Some(StorageCheckpointForm::CreateCheckpoint {
            store_root: StorageRootIdentifier::Configuration,
            schema_version: StorageSchemaVersion::V1,
        }),
        ..StorageCheckpointInputFormsOverrides::default()
    });
    let cp_late = build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
        checkpoint_request_form: Some(StorageCheckpointForm::CreateCheckpoint {
            store_root: StorageRootIdentifier::JobStore,
            schema_version: StorageSchemaVersion::V1,
        }),
        ..StorageCheckpointInputFormsOverrides::default()
    });
    let accepted_tx_early =
        build_storage_accepted_transaction_forms(StorageAcceptedTransactionFormsOverrides {
            max_batch_operations: Some(4),
            ..StorageAcceptedTransactionFormsOverrides::default()
        });
    let accepted_tx_late =
        build_storage_accepted_transaction_forms(StorageAcceptedTransactionFormsOverrides {
            max_batch_operations: Some(16),
            ..StorageAcceptedTransactionFormsOverrides::default()
        });
    let accepted_cp_early =
        build_storage_accepted_checkpoint_forms(StorageAcceptedCheckpointFormsOverrides {
            scoped_table_schema_count: Some(1),
            ..StorageAcceptedCheckpointFormsOverrides::default()
        });
    let accepted_cp_late =
        build_storage_accepted_checkpoint_forms(StorageAcceptedCheckpointFormsOverrides {
            scoped_table_schema_count: Some(5),
            ..StorageAcceptedCheckpointFormsOverrides::default()
        });
    let params_tx = build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default());
    let params_cp = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });

    // Act
    let domain_set: BTreeSet<StorageOperationDomain> =
        StorageOperationDomain::ALL.into_iter().rev().collect();
    let input_set = BTreeSet::from([
        StorageInputForms::Checkpoint(cp_late),
        StorageInputForms::Transaction(tx_late),
        StorageInputForms::Checkpoint(cp_early),
        StorageInputForms::Transaction(tx_early),
    ]);
    let accepted_set = BTreeSet::from([
        StorageAcceptedForms::Checkpoint(accepted_cp_late),
        StorageAcceptedForms::Transaction(accepted_tx_late),
        StorageAcceptedForms::Checkpoint(accepted_cp_early),
        StorageAcceptedForms::Transaction(accepted_tx_early),
    ]);
    let deps_set = BTreeSet::from([
        build_storage_acceptance_deps(StorageAcceptanceDepsOverrides),
        StorageAcceptanceDeps,
    ]);
    let params_set = BTreeSet::from([params_cp, params_tx]);

    // Assert
    assert!(
        StorageOperationDomain::ALL
            .windows(2)
            .all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code())
    );
    assert_eq!(
        domain_set.into_iter().collect::<Vec<_>>(),
        StorageOperationDomain::ALL.to_vec()
    );
    assert!(tx_early < tx_late);
    assert!(ticket_early < ticket_late);
    assert!(cp_early < cp_late);
    assert_eq!(
        input_set.into_iter().collect::<Vec<_>>(),
        vec![
            StorageInputForms::Transaction(tx_early),
            StorageInputForms::Transaction(tx_late),
            StorageInputForms::Checkpoint(cp_early),
            StorageInputForms::Checkpoint(cp_late),
        ]
    );
    assert_eq!(
        accepted_set.into_iter().collect::<Vec<_>>(),
        vec![
            StorageAcceptedForms::Transaction(accepted_tx_early),
            StorageAcceptedForms::Transaction(accepted_tx_late),
            StorageAcceptedForms::Checkpoint(accepted_cp_early),
            StorageAcceptedForms::Checkpoint(accepted_cp_late),
        ]
    );
    assert_eq!(deps_set.len(), 1);
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        vec![params_tx, params_cp]
    );
} // closed_sets_in_acceptance_order_deterministically_under_ord_and_btreeset

/// Covers: XA-03, BRANCH-INPUT-AND-ACCEPTED-FORMS-TRANSACTION-PROJECTIONS, BRANCH-INPUT-AND-ACCEPTED-FORMS-CHECKPOINT-PROJECTIONS
/// Contract: StorageInputForms and StorageAcceptedForms project Transaction and Checkpoint operation domains, optional idempotency scopes, member IDs, store roots, and single-use consumption flags, and mock_accept_storage_forms matches StorageAcceptanceFn.
/// Arrange: Transaction and Checkpoint variants of StorageInputForms (with Some and None idempotency scopes) and StorageAcceptedForms (with non-migration and migration checkpoints), plus mock_accept_storage_forms.
/// Act: invoke operation_domain, idempotency_scope, member_id, store_root, consumes_single_use_input, and mock_accept_storage_forms.
/// Assert: StorageInputForms projects (Transaction, Some(InnerFamilyCall)) and (Checkpoint, None), StorageAcceptedForms projects (Transaction, Redb, JobStore, false), (Checkpoint, Redb, PlaintextCas, false), and (Configuration, true), and mock_accept_storage_forms returns Ok(accepted_tx).
#[test]
fn input_and_accepted_forms_project_transaction_and_checkpoint_metadata() {
    // Arrange
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let tx_input = build_storage_input_forms(StorageInputFormsOverrides {
        input_forms: Some(StorageInputForms::Transaction(
            build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                idempotency_scope: Some(Some(IdempotencyScopeKind::InnerFamilyCall)),
                ..StorageTransactionInputFormsOverrides::default()
            }),
        )),
    });
    let cp_input = StorageInputForms::Checkpoint(build_storage_checkpoint_input_forms(
        StorageCheckpointInputFormsOverrides {
            idempotency_scope: Some(None),
            ..StorageCheckpointInputFormsOverrides::default()
        },
    ));
    let accepted_tx = build_storage_accepted_forms(StorageAcceptedFormsOverrides::default());
    let accepted_cp_snapshot = StorageAcceptedForms::Checkpoint(
        build_storage_accepted_checkpoint_forms(StorageAcceptedCheckpointFormsOverrides {
            store_root: Some(StorageRootIdentifier::PlaintextCas),
            consumes_single_use_migration_ticket: Some(false),
            ..StorageAcceptedCheckpointFormsOverrides::default()
        }),
    );
    let accepted_cp_migration = StorageAcceptedForms::Checkpoint(
        build_storage_accepted_checkpoint_forms(StorageAcceptedCheckpointFormsOverrides {
            request_form: Some(StorageCheckpointForm::CommitMigration {
                store_root: StorageRootIdentifier::Configuration,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            }),
            ..StorageAcceptedCheckpointFormsOverrides::default()
        }),
    );
    let mock_fn: StorageAcceptanceFn = mock_accept_storage_forms;

    // Act
    let mock_result = mock_fn(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default()),
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        tx_input.operation_domain(),
        StorageOperationDomain::Transaction
    );
    assert_eq!(
        tx_input.idempotency_scope(),
        Some(IdempotencyScopeKind::InnerFamilyCall)
    );
    assert_eq!(
        cp_input.operation_domain(),
        StorageOperationDomain::Checkpoint
    );
    assert_eq!(cp_input.idempotency_scope(), None);
    assert_eq!(
        accepted_tx.operation_domain(),
        StorageOperationDomain::Transaction
    );
    assert_eq!(accepted_tx.member_id(), StorageIdentifier::Redb);
    assert_eq!(accepted_tx.store_root(), StorageRootIdentifier::JobStore);
    assert!(!accepted_tx.consumes_single_use_input());
    assert_eq!(
        accepted_cp_snapshot.operation_domain(),
        StorageOperationDomain::Checkpoint
    );
    assert_eq!(accepted_cp_snapshot.member_id(), StorageIdentifier::Redb);
    assert_eq!(
        accepted_cp_snapshot.store_root(),
        StorageRootIdentifier::PlaintextCas
    );
    assert!(!accepted_cp_snapshot.consumes_single_use_input());
    assert_eq!(
        accepted_cp_migration.store_root(),
        StorageRootIdentifier::Configuration
    );
    assert!(accepted_cp_migration.consumes_single_use_input());
    assert_eq!(mock_result, Ok(accepted_tx));
} // input_and_accepted_forms_project_transaction_and_checkpoint_metadata

/// Covers: XA-03, BRANCH-ACCEPT-OPERATION-DOMAIN-MISMATCH
/// Contract: accept_storage_forms rejects cross-domain pairings of Transaction plans with Checkpoint inputs and Checkpoint plans with Transaction inputs ahead of slot-level checks.
/// Arrange: default StorageDeclaration, one Transaction stage plan paired with Checkpoint inputs (carrying SagaRun scope to prove domain check runs first), and one Checkpoint stage plan paired with Transaction inputs.
/// Act: invoke accept_storage_forms on both cross-domain pairings.
/// Assert: Transaction plan + Checkpoint inputs returns OperationDomainMismatch on CheckpointRequestSlot; Checkpoint plan + Transaction inputs returns OperationDomainMismatch on TransactionRequestSlot.
#[test]
fn accept_storage_forms_refuses_operation_domain_mismatches_before_slot_checks() {
    // Arrange
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let tx_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default());
    let cp_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let cp_inputs_with_saga_run = StorageInputForms::Checkpoint(
        build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
            idempotency_scope: Some(Some(IdempotencyScopeKind::SagaRun)),
            ..StorageCheckpointInputFormsOverrides::default()
        }),
    );
    let tx_inputs_with_saga_run = StorageInputForms::Transaction(
        build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
            idempotency_scope: Some(Some(IdempotencyScopeKind::SagaRun)),
            ..StorageTransactionInputFormsOverrides::default()
        }),
    );

    // Act
    let tx_plan_cp_input = accept_storage_forms(
        &StorageAcceptanceDeps,
        tx_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(cp_inputs_with_saga_run),
            },
        ),
    );
    let cp_plan_tx_input = accept_storage_forms(
        &StorageAcceptanceDeps,
        cp_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(tx_inputs_with_saga_run),
            },
        ),
    );

    // Assert
    assert_eq!(
        tx_plan_cp_input,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::OperationDomainMismatch {
                expected_domain: StorageOperationDomain::Transaction,
                actual_domain: StorageOperationDomain::Checkpoint,
            },
        })
    );
    assert_eq!(
        cp_plan_tx_input,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TransactionRequestSlot),
            reason: StorageCompositionRefusalReason::OperationDomainMismatch {
                expected_domain: StorageOperationDomain::Checkpoint,
                actual_domain: StorageOperationDomain::Transaction,
            },
        })
    );
} // accept_storage_forms_refuses_operation_domain_mismatches_before_slot_checks

/// Covers: XA-03, BRANCH-ACCEPT-DISALLOWED-SAGA-RUN-IDEMPOTENCY-SCOPE
/// Contract: accept_storage_forms refuses un-derived SagaRun idempotency scopes on matching-domain stages while admitting None and every ADMITTED_STORAGE_IDEMPOTENCY_SCOPES scope.
/// Arrange: default StorageDeclaration, Transaction and Checkpoint stage plans, inputs with Some(SagaRun), None, and all four ADMITTED_STORAGE_IDEMPOTENCY_SCOPES scopes.
/// Act: evaluate accept_storage_forms across SagaRun, None, and each admitted scope.
/// Assert: SagaRun returns Err(DisallowedSagaRunIdempotencyScope) with refused_slot None on both domains, whereas None and all four admitted scopes return Ok.
#[test]
fn accept_storage_forms_refuses_saga_run_idempotency_scope() {
    // Arrange
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let tx_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default());
    let cp_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });

    // Act
    let tx_saga_run = accept_storage_forms(
        &StorageAcceptanceDeps,
        tx_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        idempotency_scope: Some(Some(IdempotencyScopeKind::SagaRun)),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let cp_saga_run = accept_storage_forms(
        &StorageAcceptanceDeps,
        cp_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        idempotency_scope: Some(Some(IdempotencyScopeKind::SagaRun)),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let tx_none_scope = accept_storage_forms(
        &StorageAcceptanceDeps,
        tx_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        idempotency_scope: Some(None),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    let expected_refusal = StorageCompositionRefusal {
        member_id: StorageIdentifier::Redb,
        refused_slot: None,
        reason: StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope,
    };
    assert_eq!(tx_saga_run, Err(expected_refusal));
    assert_eq!(cp_saga_run, Err(expected_refusal));
    assert!(tx_none_scope.is_ok());
    for scope in ADMITTED_STORAGE_IDEMPOTENCY_SCOPES {
        let admitted = accept_storage_forms(
            &StorageAcceptanceDeps,
            tx_params,
            build_storage_acceptance_payload(
                &declaration,
                StorageAcceptancePayloadOverrides {
                    input_forms: Some(StorageInputForms::Transaction(
                        build_storage_transaction_input_forms(
                            StorageTransactionInputFormsOverrides {
                                idempotency_scope: Some(Some(scope)),
                                ..StorageTransactionInputFormsOverrides::default()
                            },
                        ),
                    )),
                },
            ),
        );
        assert!(admitted.is_ok(), "admitted scope {scope:?} refused");
    }
} // accept_storage_forms_refuses_saga_run_idempotency_scope

/// Covers: XA-03, BRANCH-ACCEPT-MISSING-ZERO-SECRET-PERSISTENCE-RELATION
/// Contract: accept_storage_forms refuses any StorageDeclaration omitting StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence across both Transaction and Checkpoint stages.
/// Arrange: StorageDeclaration declaring TransactionOperationsMatchTableSchema and CheckpointTablesWithinRetainedSchemaRange but omitting ZeroRawSecretAndZeroErrorPersistence.
/// Act: invoke accept_storage_forms on a valid Transaction stage and a valid Checkpoint stage against that declaration.
/// Assert: both return Err(MissingRequiredCrossSlotRelation { required_relation: ZeroRawSecretAndZeroErrorPersistence }) with refused_slot None.
#[test]
fn accept_storage_forms_refuses_declaration_missing_zero_raw_secret_persistence_relation() {
    // Arrange
    let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        cross_slot_relations: Some(BTreeSet::from([
            StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
            StorageCrossSlotRelation::CheckpointTablesWithinRetainedSchemaRange,
        ])),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let tx_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default());
    let cp_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });

    // Act
    let tx_outcome = accept_storage_forms(
        &StorageAcceptanceDeps,
        tx_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides::default(),
        ),
    );
    let cp_outcome = accept_storage_forms(
        &StorageAcceptanceDeps,
        cp_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(
                        StorageCheckpointInputFormsOverrides::default(),
                    ),
                )),
            },
        ),
    );

    // Assert
    let expected = Err(StorageCompositionRefusal {
        member_id: StorageIdentifier::Redb,
        refused_slot: None,
        reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
            required_relation: StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
        },
    });
    assert_eq!(tx_outcome, expected);
    assert_eq!(cp_outcome, expected);
} // accept_storage_forms_refuses_declaration_missing_zero_raw_secret_persistence_relation
