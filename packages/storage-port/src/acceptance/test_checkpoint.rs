//! Unit tests for checkpoint `CheckpointRequestSlot` plan alignment, store-root scoping, cross-slot relations,
//! crash-repetition posture, and checkpoint-form admission in [`super::accept_storage_forms`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use crate::declaration::{
    StorageCheckpointForm, StorageCheckpointOperationKind, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclarationConstructorParamsOverrides, StorageIdentifier,
    StorageInputSlot, StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionForm, build_storage_declaration, build_storage_plan_params,
};

use super::{
    StorageAcceptanceDeps, StorageAcceptanceParamsOverrides, StorageAcceptancePayloadOverrides,
    StorageCheckpointInputFormsOverrides, StorageCompositionRefusal,
    StorageCompositionRefusalReason, StorageInputForms, accept_storage_forms,
    build_storage_acceptance_params, build_storage_acceptance_payload,
    build_storage_checkpoint_input_forms,
};

/// Covers: XA-03, BRANCH-ACCEPT-CP-REQUEST-DISAGREES-WITH-PLAN, BRANCH-ACCEPT-CP-STORE-ROOT-OUT-OF-SCOPE
/// Contract: accept_storage_forms refuses CheckpointRequestSlot forms disagreeing with StorageStageOperationPlan::Checkpoint before member scope checks, and refuses out-of-scope store roots once plan and request agree.
/// Arrange: JobStore-only StorageDeclaration, a JobStore CreateCheckpoint plan receiving VerifyCheckpoint or PlaintextCas CreateCheckpoint requests, and a PlaintextCas CreateCheckpoint plan receiving a matching PlaintextCas CreateCheckpoint request.
/// Act: invoke accept_storage_forms across all three cases.
/// Assert: plan disagreements return CheckpointDisagreesWithPlan on CheckpointRequestSlot; matching out-of-scope request returns StoreRootOutOfScope { store_root: PlaintextCas } on CheckpointRequestSlot.
#[test]
fn accept_storage_forms_refuses_checkpoint_plan_disagreements_and_out_of_scope_store_roots() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([StorageTransactionForm::AtomicWrite {
            table_schema: jobs_schema,
        }])),
        accepted_checkpoint_forms: Some(BTreeSet::from([
            StorageCheckpointForm::CreateCheckpoint {
                store_root: StorageRootIdentifier::JobStore,
                schema_version: StorageSchemaVersion::V1,
            },
        ])),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let job_create_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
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
    let cas_create_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::PlaintextCas,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let verify_job_cp = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let create_cas_cp = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::PlaintextCas,
        schema_version: StorageSchemaVersion::V1,
    };

    // Act
    let op_mismatch = accept_storage_forms(
        &StorageAcceptanceDeps,
        job_create_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(verify_job_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let root_mismatch_vs_plan = accept_storage_forms(
        &StorageAcceptanceDeps,
        job_create_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(create_cas_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let out_of_scope_root = accept_storage_forms(
        &StorageAcceptanceDeps,
        cas_create_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(create_cas_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        op_mismatch,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::CheckpointDisagreesWithPlan {
                expected_store_root: StorageRootIdentifier::JobStore,
                expected_operation: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                expected_source_version: StorageSchemaVersion::V1,
                expected_target_version: StorageSchemaVersion::V1,
                actual_checkpoint_form: verify_job_cp,
            },
        })
    );
    assert_eq!(
        root_mismatch_vs_plan,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::CheckpointDisagreesWithPlan {
                expected_store_root: StorageRootIdentifier::JobStore,
                expected_operation: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                expected_source_version: StorageSchemaVersion::V1,
                expected_target_version: StorageSchemaVersion::V1,
                actual_checkpoint_form: create_cas_cp,
            },
        })
    );
    assert_eq!(
        out_of_scope_root,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::StoreRootOutOfScope {
                store_root: StorageRootIdentifier::PlaintextCas,
            },
        })
    );
} // accept_storage_forms_refuses_checkpoint_plan_disagreements_and_out_of_scope_store_roots

/// Covers: XA-03, SW-05, BRANCH-ACCEPT-CP-MISSING-REQUIRED-CROSS-SLOT-RELATION
/// Contract: accept_storage_forms requires CheckpointTablesWithinRetainedSchemaRange first on every checkpoint, SeparateCasAndCiphertextBudgets on PlaintextCas/OwnedCiphertext roots, and MigrationTicketMatchesCheckpointForm on PrepareMigration/CommitMigration while allowing non-CAS/non-migration checkpoints to omit unrelated relations.
/// Arrange: declarations omitting CheckpointTablesWithinRetainedSchemaRange, SeparateCasAndCiphertextBudgets, or MigrationTicketMatchesCheckpointForm, tested on PlaintextCas, OwnedCiphertext, and JobStore checkpoints.
/// Act: invoke accept_storage_forms across missing-relation and least-authority counterfactual cases.
/// Assert: missing required relations return Err(MissingRequiredCrossSlotRelation) in fixed order with refused_slot None, while JobStore CreateCheckpoint succeeds with only CheckpointTablesWithinRetainedSchemaRange and ZeroRawSecretAndZeroErrorPersistence.
#[test]
fn accept_storage_forms_refuses_checkpoint_missing_required_cross_slot_relations_in_fixed_order() {
    // Arrange
    let decl_missing_retained =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
            ])),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });
    let decl_only_checkpoint_base =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                StorageCrossSlotRelation::CheckpointTablesWithinRetainedSchemaRange,
                StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
            ])),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });
    let cas_prepare_cp = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::PlaintextCas,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let ct_create_cp = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::OwnedCiphertext,
        schema_version: StorageSchemaVersion::V1,
    };
    let job_prepare_cp = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let job_create_cp = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_prepare_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::PlaintextCas,
                    operation_kind: StorageCheckpointOperationKind::PrepareSchemaMigration,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });

    // Act
    let missing_retained = accept_storage_forms(
        &StorageAcceptanceDeps,
        cas_prepare_params,
        build_storage_acceptance_payload(
            &decl_missing_retained,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(cas_prepare_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let cas_missing_sw05_before_migration = accept_storage_forms(
        &StorageAcceptanceDeps,
        cas_prepare_params,
        build_storage_acceptance_payload(
            &decl_only_checkpoint_base,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(cas_prepare_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let ct_missing_sw05 = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                        target_store_root: StorageRootIdentifier::OwnedCiphertext,
                        operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                        source_or_active_version: StorageSchemaVersion::V1,
                        target_version: StorageSchemaVersion::V1,
                    }),
                },
            )),
        }),
        build_storage_acceptance_payload(
            &decl_only_checkpoint_base,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(ct_create_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let job_missing_migration_relation = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                        target_store_root: StorageRootIdentifier::JobStore,
                        operation_kind: StorageCheckpointOperationKind::PrepareSchemaMigration,
                        source_or_active_version: StorageSchemaVersion::V1,
                        target_version: StorageSchemaVersion::V1,
                    }),
                },
            )),
        }),
        build_storage_acceptance_payload(
            &decl_only_checkpoint_base,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(job_prepare_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let job_create_admitted = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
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
        }),
        build_storage_acceptance_payload(
            &decl_only_checkpoint_base,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(job_create_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        missing_retained,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation:
                    StorageCrossSlotRelation::CheckpointTablesWithinRetainedSchemaRange,
            },
        })
    );
    let expected_sw05 = Err(StorageCompositionRefusal {
        member_id: StorageIdentifier::Redb,
        refused_slot: None,
        reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
            required_relation: StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
        },
    });
    assert_eq!(cas_missing_sw05_before_migration, expected_sw05);
    assert_eq!(ct_missing_sw05, expected_sw05);
    assert_eq!(
        job_missing_migration_relation,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation: StorageCrossSlotRelation::MigrationTicketMatchesCheckpointForm,
            },
        })
    );
    assert!(job_create_admitted.is_ok());
} // accept_storage_forms_refuses_checkpoint_missing_required_cross_slot_relations_in_fixed_order

/// Covers: XA-03, BRANCH-ACCEPT-CP-MUTATING-STAGE-ON-READ-ONLY-CRASH-REPETITION, BRANCH-ACCEPT-CP-UNACCEPTED-CHECKPOINT-FORM
/// Contract: accept_storage_forms refuses mutating checkpoint stages on ReadOnlyIdempotent declarations (while admitting VerifyCheckpoint) and refuses unaccepted StorageCheckpointForm variants on AcidRollbackAndKeyIdempotent declarations.
/// Arrange: one ReadOnlyIdempotent declaration accepting VerifyCheckpoint alone and one AcidRollbackAndKeyIdempotent declaration accepting VerifyCheckpoint alone (omitting CreateCheckpoint).
/// Act: evaluate CreateCheckpoint and VerifyCheckpoint on the ReadOnlyIdempotent declaration and CreateCheckpoint on the AcidRollbackAndKeyIdempotent declaration.
/// Assert: mutating checkpoint on ReadOnlyIdempotent returns MutatingStageOnReadOnlyCrashRepetition, VerifyCheckpoint on ReadOnlyIdempotent returns Ok, and omitted CreateCheckpoint on AcidRollbackAndKeyIdempotent returns UnacceptedCheckpointForm.
#[test]
fn accept_storage_forms_refuses_mutating_checkpoint_on_read_only_and_unaccepted_checkpoint_forms() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let verify_cp = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let create_cp = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let read_only_decl = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([StorageTransactionForm::ReadSnapshot {
            table_schema: jobs_schema,
        }])),
        accepted_checkpoint_forms: Some(BTreeSet::from([verify_cp])),
        performs_irreversible_effect: Some(false),
        finality_mode: Some(None),
        crash_repetition: Some(StorageCrashRepetitionBehavior::ReadOnlyIdempotent),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let acid_verify_only_decl =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            accepted_checkpoint_forms: Some(BTreeSet::from([verify_cp])),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });
    let create_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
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
    let verify_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });

    // Act
    let read_only_mutating = accept_storage_forms(
        &StorageAcceptanceDeps,
        create_params,
        build_storage_acceptance_payload(
            &read_only_decl,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(create_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let read_only_verify = accept_storage_forms(
        &StorageAcceptanceDeps,
        verify_params,
        build_storage_acceptance_payload(
            &read_only_decl,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(verify_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let unaccepted_cp = accept_storage_forms(
        &StorageAcceptanceDeps,
        create_params,
        build_storage_acceptance_payload(
            &acid_verify_only_decl,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(create_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        read_only_mutating,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition,
        })
    );
    assert!(read_only_verify.is_ok());
    assert_eq!(
        unaccepted_cp,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::CheckpointRequestSlot),
            reason: StorageCompositionRefusalReason::UnacceptedCheckpointForm {
                checkpoint_form: create_cp,
            },
        })
    );
} // accept_storage_forms_refuses_mutating_checkpoint_on_read_only_and_unaccepted_checkpoint_forms
