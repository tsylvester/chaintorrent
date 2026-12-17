//! Unit tests for transaction `TableSchemaSlot` plan alignment, store-root scoping, schema admission,
//! cross-slot relations, and upstream `SW-05` / `protocol-products` form expectations in [`super::accept_storage_forms`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    StorageBudgetDomain, StorageCheckpointForm, StorageCrossSlotRelation,
    StorageDeclarationConstructorParamsOverrides, StorageIdentifier, StorageInputSlot,
    StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionMode, build_storage_declaration, build_storage_plan_params,
};

use super::{
    StorageAcceptanceDeps, StorageAcceptanceParamsOverrides, StorageAcceptancePayloadOverrides,
    StorageCompositionRefusal, StorageCompositionRefusalReason, StorageInputForms,
    StorageTransactionInputFormsOverrides, accept_storage_forms, build_storage_acceptance_params,
    build_storage_acceptance_payload, build_storage_transaction_input_forms,
};

/// Covers: XA-03, BRANCH-ACCEPT-TX-TABLE-SCHEMA-DISAGREES-WITH-PLAN
/// Contract: accept_storage_forms refuses TableSchemaSlot descriptors disagreeing with expected_table_schema in StorageStageOperationPlan::Transaction before member root or form checks.
/// Arrange: JobStore-only StorageDeclaration, stage plan expecting Jobs V1, and Transaction inputs presenting CasIndex V1 on TableSchemaSlot.
/// Act: invoke accept_storage_forms.
/// Assert: returns Err(TableSchemaDisagreesWithPlan) on TableSchemaSlot rather than StoreRootOutOfScope.
#[test]
fn accept_storage_forms_refuses_transaction_table_schema_disagreeing_with_stage_plan() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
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

    // Act
    let outcome = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default()),
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        table_schema_form: Some(cas_schema),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        outcome,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::TableSchemaDisagreesWithPlan {
                expected_table_schema: jobs_schema,
                actual_table_schema: cas_schema,
            },
        })
    );
} // accept_storage_forms_refuses_transaction_table_schema_disagreeing_with_stage_plan

/// Covers: XA-03, BRANCH-ACCEPT-TX-STORE-ROOT-OUT-OF-SCOPE
/// Contract: accept_storage_forms refuses a transaction targeting a store root excluded from payload.declaration.scoped_store_roots().
/// Arrange: JobStore-only StorageDeclaration and a matching CasIndex stage plan + CasIndex Transaction inputs targeting PlaintextCas.
/// Act: invoke accept_storage_forms.
/// Assert: returns Err(StoreRootOutOfScope { store_root: PlaintextCas }) on TableSchemaSlot.
#[test]
fn accept_storage_forms_refuses_transaction_store_root_outside_scoped_store_roots() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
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
    let cas_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: cas_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 4,
                }),
            },
        )),
    });

    // Act
    let outcome = accept_storage_forms(
        &StorageAcceptanceDeps,
        cas_params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        table_schema_form: Some(cas_schema),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        outcome,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::StoreRootOutOfScope {
                store_root: StorageRootIdentifier::PlaintextCas,
            },
        })
    );
} // accept_storage_forms_refuses_transaction_store_root_outside_scoped_store_roots

/// Covers: XA-03, BRANCH-ACCEPT-TX-UNACCEPTED-TABLE-SCHEMA-FORM
/// Contract: accept_storage_forms refuses a TableSchemaSlot form whose store root is in scope but whose schema parameterization is omitted from accepted_table_schemas.
/// Arrange: OwnedCiphertext-scoped StorageDeclaration accepting CtMerkle512_4kV1 BitTorrentV1 CiphertextIndex alone, paired with a stage plan and inputs requesting Blake3Bao1k BitTorrentV1 CiphertextIndex.
/// Act: invoke accept_storage_forms.
/// Assert: returns Err(UnacceptedTableSchemaForm) on TableSchemaSlot.
#[test]
fn accept_storage_forms_refuses_unaccepted_table_schema_form_within_scoped_store_root() {
    // Arrange
    let accepted_ct = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let unaccepted_ct = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::OwnedCiphertext])),
        accepted_table_schemas: Some(BTreeSet::from([accepted_ct])),
        accepted_transaction_forms: Some(BTreeSet::from([StorageTransactionForm::AtomicWrite {
            table_schema: accepted_ct,
        }])),
        accepted_checkpoint_forms: Some(BTreeSet::from([
            StorageCheckpointForm::CreateCheckpoint {
                store_root: StorageRootIdentifier::OwnedCiphertext,
                schema_version: StorageSchemaVersion::V1,
            },
        ])),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: unaccepted_ct,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 4,
                }),
            },
        )),
    });

    // Act
    let outcome = accept_storage_forms(
        &StorageAcceptanceDeps,
        params,
        build_storage_acceptance_payload(
            &declaration,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(StorageInputForms::Transaction(
                    build_storage_transaction_input_forms(StorageTransactionInputFormsOverrides {
                        table_schema_form: Some(unaccepted_ct),
                        ..StorageTransactionInputFormsOverrides::default()
                    }),
                )),
            },
        ),
    );

    // Assert
    assert_eq!(
        outcome,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: Some(StorageInputSlot::TableSchemaSlot),
            reason: StorageCompositionRefusalReason::UnacceptedTableSchemaForm {
                table_schema: unaccepted_ct,
            },
        })
    );
} // accept_storage_forms_refuses_unaccepted_table_schema_form_within_scoped_store_root

/// Covers: XA-03, SW-05, BRANCH-ACCEPT-TX-MISSING-REQUIRED-CROSS-SLOT-RELATION
/// Contract: accept_storage_forms requires TransactionOperationsMatchTableSchema on every transaction stage (checked first) and SeparateCasAndCiphertextBudgets on PlaintextCas and CiphertextStore tables while permitting metadata tables to omit SeparateCasAndCiphertextBudgets.
/// Arrange: declarations omitting TransactionOperationsMatchTableSchema or omitting SeparateCasAndCiphertextBudgets, tested against CasIndex, CiphertextIndex, and Jobs.
/// Act: invoke accept_storage_forms on CasIndex without TransactionOperationsMatchTableSchema, CasIndex and CiphertextIndex without SeparateCasAndCiphertextBudgets, and Jobs without SeparateCasAndCiphertextBudgets.
/// Assert: missing TransactionOperationsMatchTableSchema fails first, CasIndex and CiphertextIndex fail with SeparateCasAndCiphertextBudgets, and Jobs is admitted.
#[test]
fn accept_storage_forms_refuses_transaction_missing_required_cross_slot_relations() {
    // Arrange
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let decl_missing_tx_match =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
            ])),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });
    let decl_missing_sw05 =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::from([
                StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
                StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
            ])),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });
    let cas_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: cas_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 4,
                }),
            },
        )),
    });
    let ct_params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: ct_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 4,
                }),
            },
        )),
    });
    let cas_input = StorageInputForms::Transaction(build_storage_transaction_input_forms(
        StorageTransactionInputFormsOverrides {
            table_schema_form: Some(cas_schema),
            ..StorageTransactionInputFormsOverrides::default()
        },
    ));
    let ct_input = StorageInputForms::Transaction(build_storage_transaction_input_forms(
        StorageTransactionInputFormsOverrides {
            table_schema_form: Some(ct_schema),
            ..StorageTransactionInputFormsOverrides::default()
        },
    ));

    // Act
    let missing_tx_match = accept_storage_forms(
        &StorageAcceptanceDeps,
        cas_params,
        build_storage_acceptance_payload(
            &decl_missing_tx_match,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(cas_input),
            },
        ),
    );
    let cas_missing_sw05 = accept_storage_forms(
        &StorageAcceptanceDeps,
        cas_params,
        build_storage_acceptance_payload(
            &decl_missing_sw05,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(cas_input),
            },
        ),
    );
    let ct_missing_sw05 = accept_storage_forms(
        &StorageAcceptanceDeps,
        ct_params,
        build_storage_acceptance_payload(
            &decl_missing_sw05,
            StorageAcceptancePayloadOverrides {
                input_forms: Some(ct_input),
            },
        ),
    );
    let jobs_without_sw05 = accept_storage_forms(
        &StorageAcceptanceDeps,
        build_storage_acceptance_params(StorageAcceptanceParamsOverrides::default()),
        build_storage_acceptance_payload(
            &decl_missing_sw05,
            StorageAcceptancePayloadOverrides::default(),
        ),
    );

    // Assert
    assert_eq!(
        missing_tx_match,
        Err(StorageCompositionRefusal {
            member_id: StorageIdentifier::Redb,
            refused_slot: None,
            reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation: StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
            },
        })
    );
    let expected_sw05_refusal = Err(StorageCompositionRefusal {
        member_id: StorageIdentifier::Redb,
        refused_slot: None,
        reason: StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
            required_relation: StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
        },
    });
    assert_eq!(cas_missing_sw05, expected_sw05_refusal);
    assert_eq!(ct_missing_sw05, expected_sw05_refusal);
    assert!(jobs_without_sw05.is_ok());
} // accept_storage_forms_refuses_transaction_missing_required_cross_slot_relations

/// Covers: IC-05, SW-05, BRANCH-ACCEPT-TX-UPSTREAM-BUDGET-OR-PRODUCT-FORM-CONFLICT
/// Contract: accept_storage_forms checks expected_budget_domain, expected_commitment_scheme, expected_locator_kind, expected_principal_id_form, and expected_entitlement_id_form in fixed order against TableSchemaSlot.
/// Arrange: default StorageDeclaration and a table of cases exercising all five upstream expectation conflicts across CasIndex, CiphertextIndex, Settings, Entitlements, and Jobs.
/// Act: invoke accept_storage_forms for each conflict row.
/// Assert: each row returns Err(StorageCompositionRefusal) on TableSchemaSlot with the exact matching expectation-disagreement reason.
#[test]
fn accept_storage_forms_refuses_upstream_budget_or_protocol_product_form_conflicts_in_fixed_order()
{
    // Arrange
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let settings_schema = StorageTableSchemaForm::Settings {
        schema_version: StorageSchemaVersion::V1,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let entitlements_schema = StorageTableSchemaForm::Entitlements {
        schema_version: StorageSchemaVersion::V1,
        entitlement_id_form: EntitlementIdFormDescriptor::EvmUint256,
    };
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cases: &[(
        &str,
        StorageTableSchemaForm,
        StorageTransactionInputFormsOverrides,
        StorageCompositionRefusalReason,
    )] = &[
        (
            "budget_domain_checked_before_commitment_scheme",
            cas_schema,
            StorageTransactionInputFormsOverrides {
                table_schema_form: Some(cas_schema),
                expected_budget_domain: Some(Some(StorageBudgetDomain::CiphertextStore)),
                expected_commitment_scheme: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                ..StorageTransactionInputFormsOverrides::default()
            },
            StorageCompositionRefusalReason::BudgetDomainDisagreesWithExpectation {
                table_schema: cas_schema,
                expected_budget_domain: StorageBudgetDomain::CiphertextStore,
                actual_budget_domain: StorageBudgetDomain::PlaintextCas,
            },
        ),
        (
            "cas_index_requires_ct_merkle_512_4k_v1",
            cas_schema,
            StorageTransactionInputFormsOverrides {
                table_schema_form: Some(cas_schema),
                expected_commitment_scheme: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                ..StorageTransactionInputFormsOverrides::default()
            },
            StorageCompositionRefusalReason::CommitmentSchemeDisagreesWithExpectation {
                table_schema: cas_schema,
                expected_scheme: CommitmentSchemeId::Blake3Bao1k,
                actual_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            },
        ),
        (
            "ciphertext_locator_kind_mismatch",
            ct_schema,
            StorageTransactionInputFormsOverrides {
                table_schema_form: Some(ct_schema),
                expected_commitment_scheme: Some(Some(CommitmentSchemeId::Blake3Bao1k)),
                expected_locator_kind: Some(Some(SwarmLocatorKind::MerkleStreamNative)),
                ..StorageTransactionInputFormsOverrides::default()
            },
            StorageCompositionRefusalReason::LocatorKindDisagreesWithExpectation {
                table_schema: ct_schema,
                expected_locator_kind: SwarmLocatorKind::MerkleStreamNative,
                actual_locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
            },
        ),
        (
            "settings_principal_id_form_mismatch",
            settings_schema,
            StorageTransactionInputFormsOverrides {
                table_schema_form: Some(settings_schema),
                expected_principal_id_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
                ..StorageTransactionInputFormsOverrides::default()
            },
            StorageCompositionRefusalReason::PrincipalIdFormDisagreesWithExpectation {
                table_schema: settings_schema,
                expected_principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            },
        ),
        (
            "entitlements_entitlement_id_form_mismatch",
            entitlements_schema,
            StorageTransactionInputFormsOverrides {
                table_schema_form: Some(entitlements_schema),
                expected_entitlement_id_form: Some(Some(
                    EntitlementIdFormDescriptor::ProtocolBytes64,
                )),
                ..StorageTransactionInputFormsOverrides::default()
            },
            StorageCompositionRefusalReason::EntitlementIdFormDisagreesWithExpectation {
                table_schema: entitlements_schema,
                expected_entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_id_form: Some(EntitlementIdFormDescriptor::EvmUint256),
            },
        ),
        (
            "jobs_table_has_no_commitment_scheme",
            jobs_schema,
            StorageTransactionInputFormsOverrides {
                table_schema_form: Some(jobs_schema),
                expected_commitment_scheme: Some(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
                ..StorageTransactionInputFormsOverrides::default()
            },
            StorageCompositionRefusalReason::CommitmentSchemeDisagreesWithExpectation {
                table_schema: jobs_schema,
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: None,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|(label, schema, input_overrides, expected_reason)| {
            let params = build_storage_acceptance_params(StorageAcceptanceParamsOverrides {
                plan_params: Some(build_storage_plan_params(
                    StoragePlanParamsConstructorParamsOverrides {
                        operation_plan: Some(StorageStageOperationPlan::Transaction {
                            expected_table_schema: *schema,
                            required_mode: StorageTransactionMode::ReadWriteAtomic,
                            requires_fencing_token: false,
                            max_batch_operations: 4,
                        }),
                    },
                )),
            });
            let actual = accept_storage_forms(
                &StorageAcceptanceDeps,
                params,
                build_storage_acceptance_payload(
                    &declaration,
                    StorageAcceptancePayloadOverrides {
                        input_forms: Some(StorageInputForms::Transaction(
                            build_storage_transaction_input_forms(*input_overrides),
                        )),
                    },
                ),
            );
            (*label, actual, *expected_reason)
        })
        .collect();

    // Assert
    for (label, actual, expected_reason) in outcomes {
        assert_eq!(
            actual,
            Err(StorageCompositionRefusal {
                member_id: StorageIdentifier::Redb,
                refused_slot: Some(StorageInputSlot::TableSchemaSlot),
                reason: expected_reason,
            }),
            "case failed: {label}"
        );
    }
} // accept_storage_forms_refuses_upstream_budget_or_protocol_product_form_conflicts_in_fixed_order
