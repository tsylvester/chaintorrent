//! Unit tests for closed identifier spellings, wire codes, boundary admissions, projections, and canonical
//! closed-set `Ord` ordering across `storage_port::declaration`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeSet, HashSet};

use super::identifiers::is_schema_wire_code_within_retained_range;
use super::interface::{
    StorageBudgetDomain, StorageCheckpointOperationKind, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclarationDomain, StorageDeclarationError,
    StorageEncodingVersion, StorageFinalityMode, StorageHoldingKind, StorageIdentifier,
    StorageInheritedProperty, StorageInnerBackingKind, StorageInputSlot, StorageIsolationLevel,
    StorageProductKind, StorageRecordOperationKind, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableId, StorageTransactionMode,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageStageOperationPlan,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionResultForm,
};
use super::interface_products::StorageTableOperationView;
use super::mock::{
    StorageDeclarationConstructorParamsOverrides, StorageFormInheritanceRuleOverrides,
    StoragePlanParamsConstructorParamsOverrides, StorageTableKeyViewOverrides,
    StorageTableRecordViewOverrides, build_storage_declaration,
    build_storage_form_inheritance_rule, build_storage_plan_params, build_storage_table_key_view,
    build_storage_table_record_view,
};
use super::mock_conformance::StorageFormConformanceCheck;

macro_rules! assert_closed_identifier_round_trip_and_refusals {
    ($ty:ty, $domain:expr) => {{
        let mut names = HashSet::new();
        let mut codes = HashSet::new();
        for variant in <$ty>::ALL {
            let spelling = variant.name();
            let code = variant.wire_code();
            assert!(!spelling.is_empty());
            assert!(
                spelling
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            );
            assert!(names.insert(spelling));
            assert_ne!(code, 0_u8);
            assert!(codes.insert(code));
            assert_eq!(<$ty>::try_from_name(spelling), Ok(variant));
            assert_eq!(<$ty>::try_from(spelling), Ok(variant));
            assert_eq!(<$ty>::try_from_wire_code(code), Ok(variant));
            assert_eq!(<$ty>::try_from(code), Ok(variant));
        }
        assert_eq!(
            <$ty>::try_from_name("__unknown_storage_identifier__"),
            Err(StorageDeclarationError::UnknownIdentifierName {
                domain: $domain,
                unrecognized_name: String::from("__unknown_storage_identifier__"),
            })
        );
        assert_eq!(
            <$ty>::try_from("__unknown_storage_identifier__"),
            Err(StorageDeclarationError::UnknownIdentifierName {
                domain: $domain,
                unrecognized_name: String::from("__unknown_storage_identifier__"),
            })
        );
        assert_eq!(
            <$ty>::try_from_wire_code(0_u8),
            Err(StorageDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: 0_u8,
            })
        );
        assert_eq!(
            <$ty>::try_from(u8::MAX),
            Err(StorageDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: u8::MAX,
            })
        );
    }};
}

/// Covers: XA-03@v2, SW-05@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed identifier enum exposes distinct canonical snake-case spellings and nonzero wire codes that round-trip boundary admission and refuse unknown names and zero/out-of-range wire codes fail-closed.
/// Arrange: ALL slices across all nineteen closed identifier enums alongside unrecognized spellings and reserved 0_u8 / u8::MAX wire codes.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across every enum.
/// Assert: StorageDeclarationDomain::ALL enumerates all 24 domains, every variant across all 19 enums exposes a distinct snake-case spelling and nonzero wire code that round-trips uniquely, and unrecognized inputs return exact UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn closed_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let expected_domain_count = 24;

    // Act
    let actual_domain_count = StorageDeclarationDomain::ALL.len();

    // Assert
    assert_eq!(actual_domain_count, expected_domain_count);
    assert_closed_identifier_round_trip_and_refusals!(
        StorageDeclarationDomain,
        StorageDeclarationDomain::Domain
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageIdentifier,
        StorageDeclarationDomain::StorageMember
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageEncodingVersion,
        StorageDeclarationDomain::EncodingVersion
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageSchemaVersion,
        StorageDeclarationDomain::SchemaVersion
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageRootIdentifier,
        StorageDeclarationDomain::StoreRoot
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageBudgetDomain,
        StorageDeclarationDomain::BudgetDomain
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageHoldingKind,
        StorageDeclarationDomain::HoldingKind
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageTableId,
        StorageDeclarationDomain::TableId
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageTransactionMode,
        StorageDeclarationDomain::TransactionMode
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageIsolationLevel,
        StorageDeclarationDomain::IsolationLevel
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageRecordOperationKind,
        StorageDeclarationDomain::RecordOperationKind
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageCheckpointOperationKind,
        StorageDeclarationDomain::CheckpointOperationKind
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageInputSlot,
        StorageDeclarationDomain::InputSlot
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageInheritedProperty,
        StorageDeclarationDomain::InheritedProperty
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageProductKind,
        StorageDeclarationDomain::ProductKind
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageFinalityMode,
        StorageDeclarationDomain::FinalityMode
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageCrashRepetitionBehavior,
        StorageDeclarationDomain::CrashRepetition
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageInnerBackingKind,
        StorageDeclarationDomain::InnerBackingKind
    );
    assert_closed_identifier_round_trip_and_refusals!(
        StorageCrossSlotRelation,
        StorageDeclarationDomain::CrossSlotRelation
    );
} // closed_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns

/// Covers: XA-03@v2, SW-05@v2, BRANCH-SCHEMA-VERSION-WITHIN-RETAINED-RANGE, BRANCH-SCHEMA-VERSION-OUTSIDE-RETAINED-RANGE, BRANCH-HOLDING-KIND-OBLIGATED-NON-EVICTABLE, BRANCH-HOLDING-KIND-VOLUNTARY-EVICTABLE, BRANCH-HOLDING-KIND-MERGE-RETENTION-OBLIGATED, BRANCH-HOLDING-KIND-MERGE-RETENTION-VOLUNTARY, BRANCH-TABLE-AND-OPERATION-CLASSIFICATION-PROJECTIONS
/// Contract: schema-version range checks, SW-05 holding-kind eviction and merge predicates, and table/operation classification projections return their exact closed metadata values.
/// Arrange: StorageSchemaVersion::V1 and wire-code boundary triples, Obligated/Voluntary pairs, all 11 StorageTableId variants, all transaction/record/checkpoint operation variants, and all 5 StorageTableOperationView arms.
/// Act: evaluate is_within_retained_range, is_schema_wire_code_within_retained_range, is_evictable, merge_retention, budget_domain, store_root, mutates_state, is_mutation, operation_kind, and requires_single_use_ticket.
/// Assert: retained wire codes return true, unretained/inverted/unsupported ranges return false, Obligated dominates Voluntary, and every table and operation projects onto its declared domain, root, and boolean flags.
#[test]
fn schema_version_holding_kind_and_table_operation_projections_cover_all_branches() {
    // Arrange
    let v1 = StorageSchemaVersion::V1;
    let key = build_storage_table_key_view(StorageTableKeyViewOverrides::default());
    let record = build_storage_table_record_view(StorageTableRecordViewOverrides::default());
    let op_views = [
        (
            StorageTableOperationView::GetByKey { key: key.clone() },
            StorageRecordOperationKind::GetByKey,
            false,
        ),
        (
            StorageTableOperationView::RangeScan {
                start_key_inclusive: key.clone(),
                end_key_inclusive: key.clone(),
                max_records: 4,
            },
            StorageRecordOperationKind::RangeScan,
            false,
        ),
        (
            StorageTableOperationView::UpsertRecord {
                key: key.clone(),
                record: record.clone(),
            },
            StorageRecordOperationKind::UpsertRecord,
            true,
        ),
        (
            StorageTableOperationView::CompareAndSwapRecord {
                key: key.clone(),
                expected_existing: Some(record.clone()),
                replacement: record,
            },
            StorageRecordOperationKind::CompareAndSwapRecord,
            true,
        ),
        (
            StorageTableOperationView::DeleteByKey { key },
            StorageRecordOperationKind::DeleteByKey,
            true,
        ),
    ];

    // Act
    let v1_retained = v1.is_within_retained_range(v1, v1);
    let code_in_range = is_schema_wire_code_within_retained_range(2_u8, 1_u8, 3_u8);
    let code_below_min = is_schema_wire_code_within_retained_range(1_u8, 2_u8, 3_u8);
    let code_above_max = is_schema_wire_code_within_retained_range(4_u8, 1_u8, 3_u8);
    let code_inverted = is_schema_wire_code_within_retained_range(2_u8, 3_u8, 1_u8);
    let table_projections = StorageTableId::ALL.map(|t| (t, t.budget_domain(), t.store_root()));
    let op_projections: Vec<_> = op_views
        .into_iter()
        .map(|(view, expected_kind, expected_mutation)| {
            let actual_kind = view.operation_kind();
            (
                actual_kind,
                actual_kind.is_mutation(),
                expected_kind,
                expected_mutation,
            )
        })
        .collect();

    // Assert
    assert!(v1_retained);
    assert!(code_in_range);
    assert!(!code_below_min);
    assert!(!code_above_max);
    assert!(!code_inverted);

    assert!(!StorageHoldingKind::Obligated.is_evictable());
    assert!(StorageHoldingKind::Voluntary.is_evictable());
    assert_eq!(
        StorageHoldingKind::Obligated.merge_retention(StorageHoldingKind::Obligated),
        StorageHoldingKind::Obligated
    );
    assert_eq!(
        StorageHoldingKind::Obligated.merge_retention(StorageHoldingKind::Voluntary),
        StorageHoldingKind::Obligated
    );
    assert_eq!(
        StorageHoldingKind::Voluntary.merge_retention(StorageHoldingKind::Obligated),
        StorageHoldingKind::Obligated
    );
    assert_eq!(
        StorageHoldingKind::Voluntary.merge_retention(StorageHoldingKind::Voluntary),
        StorageHoldingKind::Voluntary
    );

    for (table, actual_budget, actual_root) in table_projections {
        let expected = match table {
            StorageTableId::Jobs
            | StorageTableId::Resolutions
            | StorageTableId::Requests
            | StorageTableId::Independence
            | StorageTableId::StateViews => (
                StorageBudgetDomain::TransactionalMetadata,
                StorageRootIdentifier::JobStore,
            ),
            StorageTableId::CiphertextIndex => (
                StorageBudgetDomain::CiphertextStore,
                StorageRootIdentifier::OwnedCiphertext,
            ),
            StorageTableId::CasIndex => (
                StorageBudgetDomain::PlaintextCas,
                StorageRootIdentifier::PlaintextCas,
            ),
            StorageTableId::Entitlements
            | StorageTableId::Settings
            | StorageTableId::ConsentTrace => (
                StorageBudgetDomain::TransactionalMetadata,
                StorageRootIdentifier::Configuration,
            ),
            StorageTableId::Health => (
                StorageBudgetDomain::TransactionalMetadata,
                StorageRootIdentifier::LogsAndMetrics,
            ),
        };
        assert_eq!((actual_budget, actual_root), expected);
    }

    assert!(!StorageTransactionMode::ReadOnlySnapshot.mutates_state());
    assert!(StorageTransactionMode::ReadWriteAtomic.mutates_state());

    for (actual_kind, actual_mutation, expected_kind, expected_mutation) in op_projections {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(actual_mutation, expected_mutation);
    }

    assert!(StorageCheckpointOperationKind::CreateConsistentCheckpoint.mutates_state());
    assert!(!StorageCheckpointOperationKind::VerifyCheckpointIntegrity.mutates_state());
    assert!(StorageCheckpointOperationKind::PrepareSchemaMigration.mutates_state());
    assert!(StorageCheckpointOperationKind::CommitSchemaMigration.mutates_state());
    assert!(StorageCheckpointOperationKind::RollbackToCheckpoint.mutates_state());

    assert!(
        !StorageCheckpointOperationKind::CreateConsistentCheckpoint.requires_single_use_ticket()
    );
    assert!(
        !StorageCheckpointOperationKind::VerifyCheckpointIntegrity.requires_single_use_ticket()
    );
    assert!(StorageCheckpointOperationKind::PrepareSchemaMigration.requires_single_use_ticket());
    assert!(StorageCheckpointOperationKind::CommitSchemaMigration.requires_single_use_ticket());
    assert!(!StorageCheckpointOperationKind::RollbackToCheckpoint.requires_single_use_ticket());
} // schema_version_holding_kind_and_table_operation_projections_cover_all_branches

macro_rules! assert_all_strictly_ascending_and_wire_ordered {
    ($ty:ty) => {{
        let all = <$ty>::ALL;
        for pair in all.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].wire_code() < pair[1].wire_code());
        }
        let reversed_into_set: BTreeSet<$ty> = all.into_iter().rev().collect();
        let collected: Vec<$ty> = reversed_into_set.into_iter().collect();
        assert_eq!(collected.as_slice(), &all);
    }};
}

/// Covers: XA-03@v2, SW-05@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord across all nineteen closed identifiers, all five closed form descriptors, StorageFormConformanceCheck, StorageFormInheritanceRule, StorageStageOperationPlan, StoragePlanParams, and StorageDeclaration is strictly ascending in declaration and wire_code order.
/// Arrange: ALL slices of every parameterless and parameterized closed set alongside single-field and cross-variant instances of StorageFormInheritanceRule, StorageStageOperationPlan, StoragePlanParams, and StorageDeclaration.
/// Act: compare adjacent pairs under Ord/wire_code and insert reversed sequences into BTreeSet.
/// Assert: every ALL slice is strictly ascending under Ord and wire_code, BTreeSet iteration reproduces the canonical declaration order, and StorageFormInheritanceRule, StorageStageOperationPlan, StoragePlanParams, and StorageDeclaration order deterministically across variants and single-field differences under Ord.
#[test]
fn closed_sets_and_ordered_declarations_obey_canonical_ord_and_wire_code_order() {
    // Arrange
    let rule_low = build_storage_form_inheritance_rule(StorageFormInheritanceRuleOverrides {
        inherited_property: Some(StorageInheritedProperty::TableSchema),
        source_slot: Some(StorageInputSlot::TransactionRequestSlot),
    });
    let rule_single_field_high =
        build_storage_form_inheritance_rule(StorageFormInheritanceRuleOverrides {
            inherited_property: Some(StorageInheritedProperty::TableSchema),
            source_slot: Some(StorageInputSlot::MigrationTicketSlot),
        });
    let rule_high = build_storage_form_inheritance_rule(StorageFormInheritanceRuleOverrides {
        inherited_property: Some(StorageInheritedProperty::CheckpointOperation),
        source_slot: Some(StorageInputSlot::MigrationTicketSlot),
    });
    let tx_plan_low = build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
        operation_plan: Some(StorageStageOperationPlan::Transaction {
            expected_table_schema: StorageTableSchemaForm::Jobs {
                schema_version: StorageSchemaVersion::V1,
            },
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: false,
            max_batch_operations: 1,
        }),
    });
    let tx_plan = build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides::default());
    let cp_plan = build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
        operation_plan: Some(StorageStageOperationPlan::Checkpoint {
            target_store_root: StorageRootIdentifier::JobStore,
            operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
            source_or_active_version: StorageSchemaVersion::V1,
            target_version: StorageSchemaVersion::V1,
        }),
    });
    let decl_low = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        max_operations_per_transaction: Some(1),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let decl_high = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        max_operations_per_transaction: Some(16),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });

    // Act
    let check_set: BTreeSet<_> = StorageFormConformanceCheck::ALL.into_iter().rev().collect();
    let checks: Vec<_> = check_set.into_iter().collect();
    let rule_single_field_ordered = rule_low < rule_single_field_high;
    let rule_ordered = rule_single_field_high < rule_high;
    let plan_single_field_ordered = tx_plan_low.operation_plan() < tx_plan.operation_plan();
    let plan_variant_ordered = tx_plan.operation_plan() < cp_plan.operation_plan();
    let plan_params_single_field_ordered = tx_plan_low < tx_plan;
    let plan_ordered = tx_plan < cp_plan;
    let decl_ordered = decl_low < decl_high;

    // Assert
    assert_all_strictly_ascending_and_wire_ordered!(StorageDeclarationDomain);
    assert_all_strictly_ascending_and_wire_ordered!(StorageIdentifier);
    assert_all_strictly_ascending_and_wire_ordered!(StorageEncodingVersion);
    assert_all_strictly_ascending_and_wire_ordered!(StorageSchemaVersion);
    assert_all_strictly_ascending_and_wire_ordered!(StorageRootIdentifier);
    assert_all_strictly_ascending_and_wire_ordered!(StorageBudgetDomain);
    assert_all_strictly_ascending_and_wire_ordered!(StorageHoldingKind);
    assert_all_strictly_ascending_and_wire_ordered!(StorageTableId);
    assert_all_strictly_ascending_and_wire_ordered!(StorageTransactionMode);
    assert_all_strictly_ascending_and_wire_ordered!(StorageIsolationLevel);
    assert_all_strictly_ascending_and_wire_ordered!(StorageRecordOperationKind);
    assert_all_strictly_ascending_and_wire_ordered!(StorageCheckpointOperationKind);
    assert_all_strictly_ascending_and_wire_ordered!(StorageInputSlot);
    assert_all_strictly_ascending_and_wire_ordered!(StorageInheritedProperty);
    assert_all_strictly_ascending_and_wire_ordered!(StorageProductKind);
    assert_all_strictly_ascending_and_wire_ordered!(StorageFinalityMode);
    assert_all_strictly_ascending_and_wire_ordered!(StorageCrashRepetitionBehavior);
    assert_all_strictly_ascending_and_wire_ordered!(StorageInnerBackingKind);
    assert_all_strictly_ascending_and_wire_ordered!(StorageCrossSlotRelation);
    assert_all_strictly_ascending_and_wire_ordered!(StorageTableSchemaForm);
    assert_all_strictly_ascending_and_wire_ordered!(StorageTransactionForm);
    assert_all_strictly_ascending_and_wire_ordered!(StorageTransactionResultForm);
    assert_all_strictly_ascending_and_wire_ordered!(StorageCheckpointForm);
    assert_all_strictly_ascending_and_wire_ordered!(StorageCheckpointResultForm);

    for pair in StorageFormConformanceCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(checks.as_slice(), &StorageFormConformanceCheck::ALL);

    assert!(rule_single_field_ordered);
    assert!(rule_ordered);
    assert!(plan_single_field_ordered);
    assert!(plan_variant_ordered);
    assert!(plan_params_single_field_ordered);
    assert!(plan_ordered);
    assert!(decl_ordered);
} // closed_sets_and_ordered_declarations_obey_canonical_ord_and_wire_code_order
