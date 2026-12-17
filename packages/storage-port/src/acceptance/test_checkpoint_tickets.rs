//! Unit tests for `MigrationTicketSlot` zero-secret/single-use invariants and admitted checkpoint output projections
//! in [`super::accept_storage_forms`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use crate::declaration::{
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, StorageCheckpointForm,
    StorageCheckpointOperationKind, StorageCheckpointResultForm, StorageCrashRepetitionBehavior,
    StorageDeclarationConstructorParamsOverrides, StorageFinalityMode, StorageIdentifier,
    StorageInnerBackingKind, StorageInputSlot, StoragePlanParamsConstructorParamsOverrides,
    StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan,
    build_storage_declaration, build_storage_plan_params,
};

use super::{
    ADMITTED_STORAGE_IDEMPOTENCY_SCOPES, StorageAcceptanceDeps, StorageAcceptanceParamsOverrides,
    StorageAcceptancePayloadOverrides, StorageAcceptedCheckpointForms, StorageAcceptedForms,
    StorageCheckpointInputFormsOverrides, StorageCompositionRefusal,
    StorageCompositionRefusalReason, StorageInputForms, StorageMigrationTicketSlotFormOverrides,
    accept_storage_forms, build_storage_acceptance_params, build_storage_acceptance_payload,
    build_storage_checkpoint_input_forms, build_storage_migration_ticket_slot_form,
};

/// Covers: XA-03, BRANCH-ACCEPT-CP-SECRET-BEARING-TICKET-REFUSED, BRANCH-ACCEPT-CP-UNEXPECTED-MIGRATION-TICKET, BRANCH-ACCEPT-CP-MISSING-MIGRATION-TICKET, BRANCH-ACCEPT-CP-MIGRATION-TICKET-CROSS-SLOT-CONFLICT
/// Contract: accept_storage_forms refuses secret-bearing MigrationTicketSlot descriptors ahead of ticket-presence/form checks, refuses unexpected public tickets on non-migration checkpoints, refuses missing tickets on migration checkpoints, and refuses cross-slot ticket form conflicts.
/// Arrange: default StorageDeclaration, CreateCheckpoint and PrepareMigration plans, CustodyProtected and MemoryOnly secret-backed single-use descriptors, unexpected public ticket, None ticket on PrepareMigration, and mismatched checkpoint-form and single-use-form tickets.
/// Act: invoke accept_storage_forms across all six MigrationTicketSlot refusal cases.
/// Assert: each case returns Err on MigrationTicketSlot with the exact matching refusal reason.
#[test]
fn accept_storage_forms_enforces_zero_secret_and_single_use_migration_ticket_slot_invariants() {
    // Arrange
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let create_cp = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let prepare_cp = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let commit_cp = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let expected_ticket_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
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
    let prepare_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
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
    });
    let wrapping_secret = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let piece_secret = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let secret_ticket_on_create =
        build_storage_migration_ticket_slot_form(StorageMigrationTicketSlotFormOverrides {
            single_use_form: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: wrapping_secret,
            }),
            ..StorageMigrationTicketSlotFormOverrides::default()
        });
    let secret_ticket_on_prepare =
        build_storage_migration_ticket_slot_form(StorageMigrationTicketSlotFormOverrides {
            single_use_form: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: piece_secret,
            }),
            ..StorageMigrationTicketSlotFormOverrides::default()
        });
    let valid_public_ticket = build_storage_migration_ticket_slot_form(
        StorageMigrationTicketSlotFormOverrides::default(),
    );
    let wrong_cp_form_ticket =
        build_storage_migration_ticket_slot_form(StorageMigrationTicketSlotFormOverrides {
            ticket_checkpoint_form: Some(commit_cp),
            ..StorageMigrationTicketSlotFormOverrides::default()
        });
    let wrong_su_form_ticket =
        build_storage_migration_ticket_slot_form(StorageMigrationTicketSlotFormOverrides {
            single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
            }),
            ..StorageMigrationTicketSlotFormOverrides::default()
        });

    // Act
    let secret_before_unexpected = accept_storage_forms(
        &StorageAcceptanceDeps,
        create_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(create_cp),
                        migration_ticket_form: Some(Some(secret_ticket_on_create)),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let secret_before_conflict = accept_storage_forms(
        &StorageAcceptanceDeps,
        prepare_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(prepare_cp),
                        migration_ticket_form: Some(Some(secret_ticket_on_prepare)),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let unexpected_ticket = accept_storage_forms(
        &StorageAcceptanceDeps,
        create_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(create_cp),
                        migration_ticket_form: Some(Some(valid_public_ticket)),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let missing_ticket = accept_storage_forms(
        &StorageAcceptanceDeps,
        prepare_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(prepare_cp),
                        migration_ticket_form: Some(None),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let conflict_checkpoint_form = accept_storage_forms(
        &StorageAcceptanceDeps,
        prepare_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(prepare_cp),
                        migration_ticket_form: Some(Some(wrong_cp_form_ticket)),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let conflict_single_use_form = accept_storage_forms(
        &StorageAcceptanceDeps,
        prepare_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(prepare_cp),
                        migration_ticket_form: Some(Some(wrong_su_form_ticket)),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        secret_before_unexpected,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
            reason: StorageCompositionRefusalReason::SecretBearingSlotRefused {
                slot: StorageInputSlot::MigrationTicketSlot,
                secret_form: wrapping_secret,
                custody_class: SecretCustodyClass::CustodyProtected,
            },
        })
    );
    assert_eq!(
        secret_before_conflict,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
            reason: StorageCompositionRefusalReason::SecretBearingSlotRefused {
                slot: StorageInputSlot::MigrationTicketSlot,
                secret_form: piece_secret,
                custody_class: SecretCustodyClass::MemoryOnly,
            },
        })
    );
    assert_eq!(
        unexpected_ticket,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
            reason: StorageCompositionRefusalReason::UnexpectedMigrationTicketSlot {
                checkpoint_form: create_cp,
                unexpected_ticket_form: valid_public_ticket,
            },
        })
    );
    assert_eq!(
        missing_ticket,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
            reason: StorageCompositionRefusalReason::MissingMigrationTicketSlot {
                checkpoint_form: prepare_cp,
                expected_single_use_form: expected_ticket_su_form,
            },
        })
    );
    assert_eq!(
        conflict_checkpoint_form,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
            reason: StorageCompositionRefusalReason::MigrationTicketCrossSlotConflict {
                expected_checkpoint_form: prepare_cp,
                expected_single_use_form: expected_ticket_su_form,
                actual_ticket_form: wrong_cp_form_ticket,
            },
        })
    );
    assert_eq!(
        conflict_single_use_form,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::MigrationTicketSlot),
            reason: StorageCompositionRefusalReason::MigrationTicketCrossSlotConflict {
                expected_checkpoint_form: prepare_cp,
                expected_single_use_form: expected_ticket_su_form,
                actual_ticket_form: wrong_su_form_ticket,
            },
        })
    );
} // accept_storage_forms_enforces_zero_secret_and_single_use_migration_ticket_slot_invariants

/// Covers: XA-03, SW-05, BRANCH-ACCEPT-CP-ADMITTED
/// Contract: accept_storage_forms computes StorageAcceptedCheckpointForms with output result forms, single-use ticket metadata, mutates_state, and saturated scoped_table_schema_count (including 0 on Temporary).
/// Arrange: default StorageDeclaration accepting all 17 V1 table schemas, tested on Temporary VerifyCheckpoint (0 tables), JobStore CreateCheckpoint (5 tables), and OwnedCiphertext CommitMigration (4 CiphertextIndex variants).
/// Act: invoke accept_storage_forms across all three admitted checkpoint stages.
/// Assert: returns Ok(StorageAcceptedForms::Checkpoint(...)) matching independent literal counts (0, 5, 4), single-use ticket metadata, and inheritance rules.
#[test]
fn accept_storage_forms_admits_non_migration_temporary_and_migration_checkpoints() {
    // Arrange
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let temp_verify_cp = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::Temporary,
        schema_version: StorageSchemaVersion::V1,
    };
    let temp_verify_res = StorageCheckpointResultForm::CheckpointVerifiedReceipt {
        store_root: StorageRootIdentifier::Temporary,
        schema_version: StorageSchemaVersion::V1,
    };
    let job_create_cp = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let job_create_res = StorageCheckpointResultForm::CheckpointSnapshotReceipt {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let ct_commit_cp = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::OwnedCiphertext,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let ct_commit_res = StorageCheckpointResultForm::MigrationCommittedReceipt {
        store_root: StorageRootIdentifier::OwnedCiphertext,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let expected_ticket_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };

    // Act
    let temp_admitted = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                        target_store_root: StorageRootIdentifier::Temporary,
                        operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
                        source_or_active_version: StorageSchemaVersion::V1,
                        target_version: StorageSchemaVersion::V1,
                    }),
                },
            )),
        }),
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(temp_verify_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );
    let job_admitted = accept_storage_forms(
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
    let ct_migration_admitted = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
            plan_params: Some(build_storage_plan_params(
                StoragePlanParamsConstructorParamsOverrides {
                    operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                        target_store_root: StorageRootIdentifier::OwnedCiphertext,
                        operation_kind: StorageCheckpointOperationKind::CommitSchemaMigration,
                        source_or_active_version: StorageSchemaVersion::V1,
                        target_version: StorageSchemaVersion::V1,
                    }),
                },
            )),
        }),
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Checkpoint(
                    build_storage_checkpoint_input_forms(StorageCheckpointInputFormsOverrides {
                        checkpoint_request_form: Some(ct_commit_cp),
                        ..StorageCheckpointInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        temp_admitted,
        Ok(StorageAcceptedForms::Checkpoint(
            StorageAcceptedCheckpointForms {
                member_id: StorageIdentifier::Redb,
                store_root: StorageRootIdentifier::Temporary,
                request_form: temp_verify_cp,
                migration_ticket_single_use_form: None,
                consumes_single_use_migration_ticket: false,
                result_form: temp_verify_res,
                operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
                source_or_active_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
                mutates_state: false,
                scoped_table_schema_count: 0,
                admitted_idempotency_scopes: &ADMITTED_STORAGE_IDEMPOTENCY_SCOPES,
                inheritance_rules: temp_verify_res.inherited_input_fields(),
                inner_backing: StorageInnerBackingKind::ScopedFilesystem,
                performs_irreversible_effect: true,
                finality_mode: Some(StorageFinalityMode::Compensable),
                crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
                can_raise_post_admission_refusal: true,
                refusal_can_follow_own_effect: false,
            }
        ))
    );
    assert_eq!(
        job_admitted,
        Ok(StorageAcceptedForms::Checkpoint(
            StorageAcceptedCheckpointForms {
                member_id: StorageIdentifier::Redb,
                store_root: StorageRootIdentifier::JobStore,
                request_form: job_create_cp,
                migration_ticket_single_use_form: None,
                consumes_single_use_migration_ticket: false,
                result_form: job_create_res,
                operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                source_or_active_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
                mutates_state: true,
                scoped_table_schema_count: 5,
                admitted_idempotency_scopes: &ADMITTED_STORAGE_IDEMPOTENCY_SCOPES,
                inheritance_rules: job_create_res.inherited_input_fields(),
                inner_backing: StorageInnerBackingKind::ScopedFilesystem,
                performs_irreversible_effect: true,
                finality_mode: Some(StorageFinalityMode::Compensable),
                crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
                can_raise_post_admission_refusal: true,
                refusal_can_follow_own_effect: false,
            }
        ))
    );
    assert_eq!(
        ct_migration_admitted,
        Ok(StorageAcceptedForms::Checkpoint(
            StorageAcceptedCheckpointForms {
                member_id: StorageIdentifier::Redb,
                store_root: StorageRootIdentifier::OwnedCiphertext,
                request_form: ct_commit_cp,
                migration_ticket_single_use_form: Some(expected_ticket_su_form),
                consumes_single_use_migration_ticket: true,
                result_form: ct_commit_res,
                operation_kind: StorageCheckpointOperationKind::CommitSchemaMigration,
                source_or_active_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
                mutates_state: true,
                scoped_table_schema_count: 4,
                admitted_idempotency_scopes: &ADMITTED_STORAGE_IDEMPOTENCY_SCOPES,
                inheritance_rules: ct_commit_res.inherited_input_fields(),
                inner_backing: StorageInnerBackingKind::ScopedFilesystem,
                performs_irreversible_effect: true,
                finality_mode: Some(StorageFinalityMode::Compensable),
                crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
                can_raise_post_admission_refusal: true,
                refusal_can_follow_own_effect: false,
            }
        ))
    );
} // accept_storage_forms_admits_non_migration_temporary_and_migration_checkpoints
