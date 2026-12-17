//! Unit tests for [`StorageCompositionRefusal::expected_slot_name`], secret-free [`std::fmt::Display`] formatting across
//! all `23` [`StorageCompositionRefusalReason`] variants, and [`std::error::Error::source`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    StorageBudgetDomain, StorageCheckpointForm, StorageCheckpointOperationKind,
    StorageCrossSlotRelation, StorageInputSlot, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionMode,
};

use super::{
    STORAGE_STAGE_PLAN_SLOT_LABEL, StorageCompositionRefusalOverrides,
    StorageCompositionRefusalReason, StorageMigrationTicketSlotFormOverrides,
    StorageOperationDomain, build_storage_composition_refusal,
    build_storage_migration_ticket_slot_form,
};

/// Covers: IC-05, XA-03, SW-05, BRANCH-REFUSAL-EXPECTED-SLOT-NAME-TYPED-SLOT, BRANCH-REFUSAL-EXPECTED-SLOT-NAME-STAGE-PLAN, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// Contract: StorageCompositionRefusal maps Some(slot) to slot.name(), None to STORAGE_STAGE_PLAN_SLOT_LABEL, formats every closed StorageCompositionRefusalReason with canonical identifier/form names and zero raw secrets, and returns None from Error::source.
/// Arrange: all four StorageInputSlot variants, None stage-plan slot, and a table of all 23 StorageCompositionRefusalReason variants paired with expected canonical substrings.
/// Act: call expected_slot_name(), Display::to_string(), and Error::source() on each built StorageCompositionRefusal.
/// Assert: expected_slot_name matches each slot's canonical spelling or STORAGE_STAGE_PLAN_SLOT_LABEL, Display output contains member_id, slot label, and canonical reason details, and source() is None.
#[test]
fn composition_refusal_projects_expected_slot_names_secret_free_display_and_none_error_source() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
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
    let cp_create = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let cp_prepare = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let ticket_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
    let ticket_slot = build_storage_migration_ticket_slot_form(
        StorageMigrationTicketSlotFormOverrides::default(),
    );
    let cases: &[(
        Option<StorageInputSlot>,
        StorageCompositionRefusalReason,
        &str,
    )] = &[
        (
            Some(StorageInputSlot::CheckpointRequestSlot),
            StorageCompositionRefusalReason::OperationDomainMismatch {
                expected_domain: StorageOperationDomain::Transaction,
                actual_domain: StorageOperationDomain::Checkpoint,
            },
            "checkpoint",
        ),
        (
            None,
            StorageCompositionRefusalReason::DisallowedSagaRunIdempotencyScope,
            "saga_run",
        ),
        (
            None,
            StorageCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                required_relation: StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
            },
            "separate_cas_and_ciphertext_budgets",
        ),
        (
            None,
            StorageCompositionRefusalReason::MutatingStageOnReadOnlyCrashRepetition,
            "read_only_idempotent",
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::StoreRootOutOfScope {
                store_root: StorageRootIdentifier::PlaintextCas,
            },
            "plaintext_cas",
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::TableSchemaDisagreesWithPlan {
                expected_table_schema: jobs_schema,
                actual_table_schema: ct_schema,
            },
            ct_schema.name(),
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::UnacceptedTableSchemaForm {
                table_schema: jobs_schema,
            },
            jobs_schema.name(),
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::BudgetDomainDisagreesWithExpectation {
                table_schema: jobs_schema,
                expected_budget_domain: StorageBudgetDomain::PlaintextCas,
                actual_budget_domain: StorageBudgetDomain::TransactionalMetadata,
            },
            "transactional_metadata",
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::CommitmentSchemeDisagreesWithExpectation {
                table_schema: ct_schema,
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            },
            "blake3_bao_1k",
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::LocatorKindDisagreesWithExpectation {
                table_schema: ct_schema,
                expected_locator_kind: SwarmLocatorKind::MerkleStreamNative,
                actual_locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
            },
            "bittorrent_v1",
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::PrincipalIdFormDisagreesWithExpectation {
                table_schema: settings_schema,
                expected_principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            },
            PrincipalIdFormDescriptor::EvmBytes20.name(),
        ),
        (
            Some(StorageInputSlot::TableSchemaSlot),
            StorageCompositionRefusalReason::EntitlementIdFormDisagreesWithExpectation {
                table_schema: entitlements_schema,
                expected_entitlement_id_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_entitlement_id_form: Some(EntitlementIdFormDescriptor::EvmUint256),
            },
            EntitlementIdFormDescriptor::EvmUint256.name(),
        ),
        (
            None,
            StorageCompositionRefusalReason::BatchOperationsExceedMemberLimit {
                requested_max_operations: MAX_TRANSACTION_OPERATIONS_U16,
                member_max_operations: 4,
            },
            "16",
        ),
        (
            Some(StorageInputSlot::TransactionRequestSlot),
            StorageCompositionRefusalReason::TransactionTableSchemaCrossSlotConflict {
                table_schema_slot: jobs_schema,
                transaction_table_schema: ct_schema,
            },
            jobs_schema.name(),
        ),
        (
            Some(StorageInputSlot::TransactionRequestSlot),
            StorageCompositionRefusalReason::TransactionModeDisagreesWithPlan {
                required_mode: StorageTransactionMode::ReadOnlySnapshot,
                actual_mode: StorageTransactionMode::ReadWriteAtomic,
            },
            "read_only_snapshot",
        ),
        (
            Some(StorageInputSlot::TransactionRequestSlot),
            StorageCompositionRefusalReason::TransactionFencingDisagreesWithPlan {
                required_fencing_token: true,
                actual_fencing_token: false,
            },
            "true",
        ),
        (
            Some(StorageInputSlot::TransactionRequestSlot),
            StorageCompositionRefusalReason::UnacceptedTransactionForm {
                transaction_form: StorageTransactionForm::LeaseFencedAtomicWrite {
                    table_schema: jobs_schema,
                },
            },
            StorageTransactionForm::LeaseFencedAtomicWrite {
                table_schema: jobs_schema,
            }
            .name(),
        ),
        (
            Some(StorageInputSlot::CheckpointRequestSlot),
            StorageCompositionRefusalReason::CheckpointDisagreesWithPlan {
                expected_store_root: StorageRootIdentifier::PlaintextCas,
                expected_operation: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
                expected_source_version: StorageSchemaVersion::V1,
                expected_target_version: StorageSchemaVersion::V1,
                actual_checkpoint_form: cp_create,
            },
            "verify_checkpoint_integrity",
        ),
        (
            Some(StorageInputSlot::CheckpointRequestSlot),
            StorageCompositionRefusalReason::UnacceptedCheckpointForm {
                checkpoint_form: cp_create,
            },
            cp_create.name(),
        ),
        (
            Some(StorageInputSlot::MigrationTicketSlot),
            StorageCompositionRefusalReason::SecretBearingSlotRefused {
                slot: StorageInputSlot::MigrationTicketSlot,
                secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                },
                custody_class: SecretCustodyClass::MemoryOnly,
            },
            "piece_group_key:memory_only:32B",
        ),
        (
            Some(StorageInputSlot::MigrationTicketSlot),
            StorageCompositionRefusalReason::UnexpectedMigrationTicketSlot {
                checkpoint_form: cp_create,
                unexpected_ticket_form: ticket_slot,
            },
            "presence_confirmation_nonce:109B",
        ),
        (
            Some(StorageInputSlot::MigrationTicketSlot),
            StorageCompositionRefusalReason::MissingMigrationTicketSlot {
                checkpoint_form: cp_prepare,
                expected_single_use_form: ticket_su_form,
            },
            cp_prepare.name(),
        ),
        (
            Some(StorageInputSlot::MigrationTicketSlot),
            StorageCompositionRefusalReason::MigrationTicketCrossSlotConflict {
                expected_checkpoint_form: cp_prepare,
                expected_single_use_form: ticket_su_form,
                actual_ticket_form: ticket_slot,
            },
            "presence_confirmation_nonce:109B",
        ),
    ];

    // Act
    let slot_names = StorageInputSlot::ALL.map(|slot| {
        build_storage_composition_refusal(StorageCompositionRefusalOverrides {
            refused_slot: Some(Some(slot)),
            ..StorageCompositionRefusalOverrides::default()
        })
        .expected_slot_name()
    });
    let stage_plan_name =
        build_storage_composition_refusal(StorageCompositionRefusalOverrides::default())
            .expected_slot_name();

    // Assert
    assert_eq!(
        slot_names,
        [
            "table_schema_slot",
            "transaction_request_slot",
            "checkpoint_request_slot",
            "migration_ticket_slot",
        ]
    );
    assert_eq!(stage_plan_name, STORAGE_STAGE_PLAN_SLOT_LABEL);
    for (refused_slot, reason, expected_fragment) in cases {
        let refusal = build_storage_composition_refusal(StorageCompositionRefusalOverrides {
            refused_slot: Some(*refused_slot),
            reason: Some(*reason),
            ..StorageCompositionRefusalOverrides::default()
        });
        let expected_slot = match refused_slot {
            Some(slot) => slot.name(),
            None => STORAGE_STAGE_PLAN_SLOT_LABEL,
        };
        let formatted = refusal.to_string();
        assert_eq!(refusal.expected_slot_name(), expected_slot);
        assert!(formatted.contains("redb"), "missing member_id: {formatted}");
        assert!(
            formatted.contains(expected_slot),
            "missing slot label {expected_slot}: {formatted}"
        );
        assert!(
            formatted.contains(expected_fragment),
            "missing fragment {expected_fragment}: {formatted}"
        );
        assert!(refusal.source().is_none());
    }
} // composition_refusal_projects_expected_slot_names_secret_free_display_and_none_error_source
