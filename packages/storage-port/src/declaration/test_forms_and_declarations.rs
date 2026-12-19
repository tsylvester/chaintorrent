//! Unit tests for closed form descriptors, inheritance rules, `StorageTableKeyView::canonical_sort_bytes`,
//! `StorageDeclaration::try_new`, and `StoragePlanParams::try_new`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeSet, HashSet};

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, build_entitlement_id,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    MAX_TRANSACTION_OPERATIONS_U16, SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    STORAGE_BYTES64_WIDTH, StorageBudgetDomain, StorageCheckpointOperationKind,
    StorageCrashRepetitionBehavior, StorageDeclarationDomain, StorageDeclarationError,
    StorageFinalityMode, StorageIdentifier, StorageInheritedProperty, StorageInnerBackingKind,
    StorageInputSlot, StorageIsolationLevel, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableId, StorageTransactionMode,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageDeclaration,
    StorageFormInheritanceRule, StoragePlanParams, StorageStageOperationPlan,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionResultForm,
};
use super::interface_products::StorageTableKeyView;
use super::mock::{
    StorageDeclarationConstructorParamsOverrides, StoragePlanParamsConstructorParamsOverrides,
    build_merkle_root_for_scheme, build_storage_declaration_constructor_params,
    build_storage_plan_params_constructor_params,
};

macro_rules! assert_form_round_trip {
    ($ty:ty, $form:expr) => {{
        assert_eq!(<$ty>::try_from_name($form.name()), Ok($form));
        assert_eq!(<$ty>::try_from($form.name()), Ok($form));
        assert_eq!(<$ty>::try_from_wire_code($form.wire_code()), Ok($form));
        assert_eq!(<$ty>::try_from($form.wire_code()), Ok($form));
    }};
}

/// Covers: XA-03@v2, SW-05@v2, BRANCH-FORM-DESCRIPTOR-SPELLING-WIRE-CODE-AND-PROJECTIONS, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN, BRANCH-OUTPUT-FORM-COMPUTATION-AND-INHERITANCE
/// Contract: all five closed form-descriptor enums expose distinct spellings, wire codes, and metadata projections, round-trip boundary admissions, refuse unknown inputs, and compute output forms with strictly ascending inheritance slices.
/// Arrange: ALL slices of StorageTableSchemaForm (17), StorageTransactionForm (51), StorageTransactionResultForm (51), StorageCheckpointForm (30), and StorageCheckpointResultForm (30).
/// Act: query projections, admit valid spellings and wire codes, refuse unknown spellings and 0_u8/u8::MAX wire codes, and compute output forms and inherited_input_fields.
/// Assert: every projection matches its closed variant, admission round-trips, unknown inputs return UnknownIdentifierName/UnknownWireCode, and inherited_input_fields are strictly ascending under Ord with zero duplicates.
#[test]
fn closed_form_descriptors_project_metadata_round_trip_and_compute_output_inheritance() {
    // Arrange
    let expected_ticket_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };

    // Act
    let unknown_table_name = StorageTableSchemaForm::try_from_name("unknown_table_form");
    let zero_table_code = StorageTableSchemaForm::try_from_wire_code(0_u8);
    let out_of_range_tx_code = StorageTransactionForm::try_from_wire_code(52_u8);
    let unknown_tx_res_name = StorageTransactionResultForm::try_from_name("unknown_tx_result");
    let unknown_cp_name = StorageCheckpointForm::try_from_name("unknown_cp_form");
    let out_of_range_cp_res_code = StorageCheckpointResultForm::try_from_wire_code(99_u8);

    // Assert
    assert_eq!(StorageTableSchemaForm::ALL.len(), 17);
    let mut table_names = HashSet::new();
    for (idx, form) in StorageTableSchemaForm::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(form.wire_code()), idx + 1);
        assert!(table_names.insert(form.name()));
        assert_form_round_trip!(StorageTableSchemaForm, form);
        assert_eq!(form.schema_version(), StorageSchemaVersion::V1);
        assert_eq!(form.budget_domain(), form.table_id().budget_domain());
        assert_eq!(form.store_root(), form.table_id().store_root());
        match form.table_id() {
            StorageTableId::CiphertextIndex => {
                assert_eq!(form.budget_domain(), StorageBudgetDomain::CiphertextStore);
                assert!(form.commitment_scheme_id().is_some());
                assert!(form.locator_kind().is_some());
            }
            StorageTableId::CasIndex => {
                assert_eq!(form.budget_domain(), StorageBudgetDomain::PlaintextCas);
                assert_eq!(
                    form.commitment_scheme_id(),
                    Some(CommitmentSchemeId::CtMerkle512_4kV1)
                );
                assert_eq!(form.locator_kind(), None);
            }
            StorageTableId::Entitlements => {
                assert!(form.entitlement_id_form().is_some());
                assert_eq!(form.principal_id_form(), None);
            }
            StorageTableId::Settings | StorageTableId::ConsentTrace => {
                assert!(form.principal_id_form().is_some());
                assert_eq!(form.entitlement_id_form(), None);
            }
            StorageTableId::Jobs
            | StorageTableId::Resolutions
            | StorageTableId::Requests
            | StorageTableId::Independence
            | StorageTableId::StateViews
            | StorageTableId::Health => {
                assert_eq!(form.commitment_scheme_id(), None);
                assert_eq!(form.locator_kind(), None);
                assert_eq!(form.principal_id_form(), None);
                assert_eq!(form.entitlement_id_form(), None);
            }
        }
    }
    assert_eq!(
        unknown_table_name,
        Err(StorageDeclarationError::UnknownIdentifierName {
            domain: StorageDeclarationDomain::TableSchemaForm,
            unrecognized_name: String::from("unknown_table_form"),
        })
    );
    assert_eq!(
        zero_table_code,
        Err(StorageDeclarationError::UnknownWireCode {
            domain: StorageDeclarationDomain::TableSchemaForm,
            wire_code: 0_u8,
        })
    );

    assert_eq!(StorageTransactionForm::ALL.len(), 51);
    assert_eq!(StorageTransactionResultForm::ALL.len(), 51);
    for tx_form in StorageTransactionForm::ALL {
        assert_eq!(
            tx_form.isolation_level(),
            StorageIsolationLevel::SnapshotSerializable
        );
        assert_form_round_trip!(StorageTransactionForm, tx_form);
        let res_form = StorageTransactionResultForm::from_request_form(tx_form);
        assert_eq!(res_form.table_schema(), tx_form.table_schema());
        assert_eq!(res_form.mode(), tx_form.mode());
        assert_eq!(res_form.is_fenced(), tx_form.requires_fencing_token());
        assert_form_round_trip!(StorageTransactionResultForm, res_form);
        let rules = res_form.inherited_input_fields();
        assert_eq!(
            rules,
            &[
                StorageFormInheritanceRule {
                    inherited_property: StorageInheritedProperty::TableSchema,
                    source_slot: StorageInputSlot::TransactionRequestSlot,
                },
                StorageFormInheritanceRule {
                    inherited_property: StorageInheritedProperty::TransactionMode,
                    source_slot: StorageInputSlot::TransactionRequestSlot,
                },
                StorageFormInheritanceRule {
                    inherited_property: StorageInheritedProperty::FencingRequirement,
                    source_slot: StorageInputSlot::TransactionRequestSlot,
                },
            ]
        );
        assert!(rules.windows(2).all(|pair| pair[0] < pair[1]));
    }
    assert_eq!(
        out_of_range_tx_code,
        Err(StorageDeclarationError::UnknownWireCode {
            domain: StorageDeclarationDomain::TransactionForm,
            wire_code: 52_u8,
        })
    );
    assert_eq!(
        unknown_tx_res_name,
        Err(StorageDeclarationError::UnknownIdentifierName {
            domain: StorageDeclarationDomain::TransactionResultForm,
            unrecognized_name: String::from("unknown_tx_result"),
        })
    );

    assert_eq!(StorageCheckpointForm::ALL.len(), 30);
    assert_eq!(StorageCheckpointResultForm::ALL.len(), 30);
    for cp_form in StorageCheckpointForm::ALL {
        assert_form_round_trip!(StorageCheckpointForm, cp_form);
        assert_eq!(
            cp_form.mutates_state(),
            cp_form.operation_kind().mutates_state()
        );
        if cp_form.requires_single_use_ticket() {
            assert_eq!(
                cp_form.single_use_ticket_form(),
                Some(expected_ticket_su_form)
            );
        } else {
            assert_eq!(cp_form.single_use_ticket_form(), None);
        }
        let cp_res = StorageCheckpointResultForm::from_request_form(cp_form);
        assert_eq!(cp_res.store_root(), cp_form.store_root());
        assert_eq!(cp_res.operation_kind(), cp_form.operation_kind());
        assert_eq!(
            cp_res.source_or_active_version(),
            cp_form.source_or_active_version()
        );
        assert_eq!(cp_res.target_version(), cp_form.target_version());
        assert_form_round_trip!(StorageCheckpointResultForm, cp_res);
        let cp_rules = cp_res.inherited_input_fields();
        assert!(cp_rules.windows(2).all(|pair| pair[0] < pair[1]));
        if cp_form.requires_single_use_ticket() {
            assert_eq!(cp_rules.len(), 8);
        } else {
            assert_eq!(cp_rules.len(), 4);
        }
    }
    assert_eq!(
        unknown_cp_name,
        Err(StorageDeclarationError::UnknownIdentifierName {
            domain: StorageDeclarationDomain::CheckpointForm,
            unrecognized_name: String::from("unknown_cp_form"),
        })
    );
    assert_eq!(
        out_of_range_cp_res_code,
        Err(StorageDeclarationError::UnknownWireCode {
            domain: StorageDeclarationDomain::CheckpointResultForm,
            wire_code: 99_u8,
        })
    );
} // closed_form_descriptors_project_metadata_round_trip_and_compute_output_inheritance

/// Covers: XA-03@v2, SW-05@v2, BRANCH-KEY-CANONICAL-SORT-BYTES-REFUSAL, BRANCH-KEY-CANONICAL-SORT-BYTES-VALID
/// Contract: StorageTableKeyView::canonical_sort_bytes refuses all-zero 64-byte keys and non-CtMerkle512_4kV1 CasAssetRoot keys, and emits canonical big-endian sort bytes for valid CiphertextRoot, CasAssetRoot, Entitlement, and Bytes64Key keys.
/// Arrange: all-zero Bytes64Key, Blake3Bao1k CasAssetRoot, Blake3Bao1k CiphertextRoot, CtMerkle512_4kV1 CasAssetRoot, EvmUint256 and ProtocolBytes64 EntitlementId keys, and non-zero Bytes64Key.
/// Act: evaluate canonical_sort_bytes on each key variant.
/// Assert: invalid keys return AllZeroBytes64Value and CasIndexRequiresCtMerkle512, and valid keys return 64-byte or 32/64-byte canonical slices preserving lexicographic order.
#[test]
fn table_key_canonical_sort_bytes_enforces_non_zero_and_cas_scheme_invariants() {
    // Arrange
    let zero_key = StorageTableKeyView::Bytes64Key([0_u8; STORAGE_BYTES64_WIDTH]);
    let bao_cas_key = StorageTableKeyView::CasAssetRoot(build_merkle_root_for_scheme(
        CommitmentSchemeId::Blake3Bao1k,
        0x44_u8,
    ));
    let bao_ct_key = StorageTableKeyView::CiphertextRoot(build_merkle_root_for_scheme(
        CommitmentSchemeId::Blake3Bao1k,
        0x44_u8,
    ));
    let ct512_cas_key = StorageTableKeyView::CasAssetRoot(build_merkle_root_for_scheme(
        CommitmentSchemeId::CtMerkle512_4kV1,
        0x55_u8,
    ));
    let evm_ent_key = StorageTableKeyView::Entitlement(build_entitlement_id(
        EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
            view: None,
        },
    ));
    let proto_ent_key = StorageTableKeyView::Entitlement(build_entitlement_id(
        EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            view: None,
        },
    ));
    let low_b64 = StorageTableKeyView::Bytes64Key([0x10_u8; STORAGE_BYTES64_WIDTH]);
    let high_b64 = StorageTableKeyView::Bytes64Key([0x20_u8; STORAGE_BYTES64_WIDTH]);

    // Act
    let zero_res = zero_key.canonical_sort_bytes();
    let bao_cas_res = bao_cas_key.canonical_sort_bytes();
    let bao_ct_bytes = bao_ct_key
        .canonical_sort_bytes()
        .expect("valid Blake3Bao1k ciphertext key");
    let ct512_cas_bytes = ct512_cas_key
        .canonical_sort_bytes()
        .expect("valid CtMerkle512 CAS key");
    let evm_ent_bytes = evm_ent_key
        .canonical_sort_bytes()
        .expect("valid EvmUint256 entitlement key");
    let proto_ent_bytes = proto_ent_key
        .canonical_sort_bytes()
        .expect("valid ProtocolBytes64 entitlement key");
    let low_bytes = low_b64
        .canonical_sort_bytes()
        .expect("valid low Bytes64Key");
    let high_bytes = high_b64
        .canonical_sort_bytes()
        .expect("valid high Bytes64Key");

    // Assert
    assert_eq!(zero_res, Err(StorageDeclarationError::AllZeroBytes64Value));
    assert_eq!(
        bao_cas_res,
        Err(StorageDeclarationError::CasIndexRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(bao_ct_bytes.len(), STORAGE_BYTES64_WIDTH);
    assert_eq!(ct512_cas_bytes, vec![0x55_u8; STORAGE_BYTES64_WIDTH]);
    assert_eq!(evm_ent_bytes.len(), 32);
    assert_eq!(proto_ent_bytes.len(), STORAGE_BYTES64_WIDTH);
    assert!(low_bytes < high_bytes);
} // table_key_canonical_sort_bytes_enforces_non_zero_and_cas_scheme_invariants

/// Covers: XA-03@v2, SW-05@v2, BRANCH-DECLARATION-TRY-NEW-INVALID-ROOTS-OR-VERSION-RANGE, BRANCH-DECLARATION-TRY-NEW-UNSCOPED-FORMS, BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY, BRANCH-DECLARATION-TRY-NEW-VALID
/// Contract: StorageDeclaration::try_new enforces non-empty store-root scoping, table/transaction/checkpoint closure, batch limits, non-empty cross-slot relations, and finality/crash-repetition coherence, admitting valid declarations with read-only getters.
/// Arrange: table of invalid StorageDeclarationConstructorParams cases covering empty roots, unscoped table/transaction/checkpoint forms, out-of-range batch ceilings, empty relations, finality/irreversibility mismatches, ReadOnlyIdempotent with mutations, and invalid refusal_can_follow_own_effect, plus a valid scoped declaration.
/// Act: evaluate StorageDeclaration::try_new across every invalid case and the valid case.
/// Assert: every invalid case returns Err(InvalidStorageDeclaration) and the valid declaration exposes exact read-only getters.
#[test]
fn storage_declaration_try_new_enforces_scope_closure_batch_relations_and_finality() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let jobs_read_tx = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let jobs_write_tx = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let cas_read_tx = StorageTransactionForm::ReadSnapshot {
        table_schema: cas_schema,
    };
    let jobs_verify_cp = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_verify_cp = StorageCheckpointForm::VerifyCheckpoint {
        store_root: StorageRootIdentifier::PlaintextCas,
        schema_version: StorageSchemaVersion::V1,
    };

    let invalid_cases = [
        (
            "BRANCH-DECLARATION-TRY-NEW-INVALID-ROOTS-OR-VERSION-RANGE: empty_scoped_roots",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    scoped_store_roots: Some(BTreeSet::new()),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-UNSCOPED-FORMS: table_schema_outside_scoped_roots",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
                    accepted_table_schemas: Some(BTreeSet::from([cas_schema])),
                    accepted_transaction_forms: Some(BTreeSet::from([cas_read_tx])),
                    accepted_checkpoint_forms: Some(BTreeSet::from([jobs_verify_cp])),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-UNSCOPED-FORMS: tx_form_outside_accepted_table_schemas",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    scoped_store_roots: Some(BTreeSet::from([
                        StorageRootIdentifier::JobStore,
                        StorageRootIdentifier::PlaintextCas,
                    ])),
                    accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
                    accepted_transaction_forms: Some(BTreeSet::from([cas_read_tx])),
                    accepted_checkpoint_forms: Some(BTreeSet::from([jobs_verify_cp])),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-UNSCOPED-FORMS: checkpoint_form_outside_scoped_roots",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
                    accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
                    accepted_transaction_forms: Some(BTreeSet::from([jobs_read_tx])),
                    accepted_checkpoint_forms: Some(BTreeSet::from([cas_verify_cp])),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY: zero_batch_limit",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    max_operations_per_transaction: Some(0),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY: over_batch_limit",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    max_operations_per_transaction: Some(MAX_TRANSACTION_OPERATIONS_U16 + 1),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY: empty_relations",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    cross_slot_relations: Some(BTreeSet::new()),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY: missing_finality",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    performs_irreversible_effect: Some(true),
                    finality_mode: Some(None),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY: read_only_with_write",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
                    accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
                    accepted_transaction_forms: Some(BTreeSet::from([jobs_write_tx])),
                    accepted_checkpoint_forms: Some(BTreeSet::from([jobs_verify_cp])),
                    performs_irreversible_effect: Some(false),
                    finality_mode: Some(None),
                    crash_repetition: Some(StorageCrashRepetitionBehavior::ReadOnlyIdempotent),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
        (
            "BRANCH-DECLARATION-TRY-NEW-INVALID-BATCH-RELATIONS-OR-FINALITY: terminal_refusal",
            build_storage_declaration_constructor_params(
                StorageDeclarationConstructorParamsOverrides {
                    performs_irreversible_effect: Some(true),
                    finality_mode: Some(Some(StorageFinalityMode::Terminal)),
                    can_raise_post_admission_refusal: Some(true),
                    refusal_can_follow_own_effect: Some(true),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            ),
        ),
    ];

    let valid_params = build_storage_declaration_constructor_params(
        StorageDeclarationConstructorParamsOverrides {
            scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
            accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
            accepted_transaction_forms: Some(BTreeSet::from([jobs_read_tx])),
            accepted_checkpoint_forms: Some(BTreeSet::from([jobs_verify_cp])),
            performs_irreversible_effect: Some(false),
            finality_mode: Some(None),
            crash_repetition: Some(StorageCrashRepetitionBehavior::ReadOnlyIdempotent),
            can_raise_post_admission_refusal: Some(false),
            refusal_can_follow_own_effect: Some(false),
            ..StorageDeclarationConstructorParamsOverrides::default()
        },
    );

    // Act
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(name, p)| (name, StorageDeclaration::try_new(p)))
        .collect();
    let valid = StorageDeclaration::try_new(valid_params).expect("valid read-only declaration");

    // Assert
    for (case_name, result) in invalid_results {
        assert_eq!(
            result,
            Err(StorageDeclarationError::InvalidStorageDeclaration),
            "case {case_name} must fail with InvalidStorageDeclaration"
        );
    }
    let expected_backing = StorageInnerBackingKind::ScopedFilesystem;
    assert_eq!(valid.member_id(), StorageIdentifier::Redb);
    assert_eq!(valid.inner_backing(), expected_backing);
    assert_eq!(
        valid.scoped_store_roots(),
        &BTreeSet::from([StorageRootIdentifier::JobStore])
    );
    assert_eq!(
        valid.accepted_table_schemas(),
        &BTreeSet::from([jobs_schema])
    );
    assert_eq!(
        valid.accepted_transaction_forms(),
        &BTreeSet::from([jobs_read_tx])
    );
    assert_eq!(
        valid.accepted_checkpoint_forms(),
        &BTreeSet::from([jobs_verify_cp])
    );
    assert_eq!(
        valid.min_retained_schema_version(),
        StorageSchemaVersion::V1
    );
    assert_eq!(
        valid.max_supported_schema_version(),
        StorageSchemaVersion::V1
    );
    assert_eq!(
        valid.max_operations_per_transaction(),
        MAX_TRANSACTION_OPERATIONS_U16
    );
    assert_eq!(valid.cross_slot_relations().len(), 5);
    assert!(!valid.performs_irreversible_effect());
    assert_eq!(valid.finality_mode(), None);
    assert_eq!(
        valid.crash_repetition(),
        StorageCrashRepetitionBehavior::ReadOnlyIdempotent
    );
    assert!(!valid.can_raise_post_admission_refusal());
    assert!(!valid.refusal_can_follow_own_effect());
} // storage_declaration_try_new_enforces_scope_closure_batch_relations_and_finality

/// Covers: XA-03@v2, BRANCH-PLAN-PARAMS-TRY-NEW-INVALID, BRANCH-PLAN-PARAMS-TRY-NEW-VALID
/// Contract: StoragePlanParams::try_new refuses zero or over-limit max_batch_operations and fenced ReadOnlySnapshot plans, while admitting valid transaction and checkpoint stage plans.
/// Arrange: zero-batch transaction plan, over-limit transaction plan, fenced ReadOnlySnapshot plan, valid ReadWriteAtomic plan, and valid PrepareSchemaMigration checkpoint plan.
/// Act: evaluate StoragePlanParams::try_new on each plan parameter struct.
/// Assert: invalid plans return Err(InvalidStorageDeclaration) and valid plans preserve operation_plan().
#[test]
fn storage_plan_params_try_new_refuses_contradictory_plans_and_admits_valid_plans() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let zero_batch =
        build_storage_plan_params_constructor_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: false,
                max_batch_operations: 0,
            }),
        });
    let over_batch =
        build_storage_plan_params_constructor_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadWriteAtomic,
                requires_fencing_token: false,
                max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16 + 1,
            }),
        });
    let fenced_read_only =
        build_storage_plan_params_constructor_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(StorageStageOperationPlan::Transaction {
                expected_table_schema: jobs_schema,
                required_mode: StorageTransactionMode::ReadOnlySnapshot,
                requires_fencing_token: true,
                max_batch_operations: 4,
            }),
        });
    let valid_tx_op = StorageStageOperationPlan::Transaction {
        expected_table_schema: jobs_schema,
        required_mode: StorageTransactionMode::ReadWriteAtomic,
        requires_fencing_token: false,
        max_batch_operations: 8,
    };
    let valid_tx =
        build_storage_plan_params_constructor_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(valid_tx_op),
        });
    let valid_cp_op = StorageStageOperationPlan::Checkpoint {
        target_store_root: StorageRootIdentifier::OwnedCiphertext,
        operation_kind: StorageCheckpointOperationKind::PrepareSchemaMigration,
        source_or_active_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let valid_cp =
        build_storage_plan_params_constructor_params(StoragePlanParamsConstructorParamsOverrides {
            operation_plan: Some(valid_cp_op),
        });

    // Act
    let zero_res = StoragePlanParams::try_new(zero_batch);
    let over_res = StoragePlanParams::try_new(over_batch);
    let fenced_ro_res = StoragePlanParams::try_new(fenced_read_only);
    let tx_res = StoragePlanParams::try_new(valid_tx);
    let cp_res = StoragePlanParams::try_new(valid_cp);

    // Assert
    assert_eq!(
        zero_res,
        Err(StorageDeclarationError::InvalidStorageDeclaration)
    );
    assert_eq!(
        over_res,
        Err(StorageDeclarationError::InvalidStorageDeclaration)
    );
    assert_eq!(
        fenced_ro_res,
        Err(StorageDeclarationError::InvalidStorageDeclaration)
    );
    assert_eq!(
        tx_res.expect("valid transaction plan").operation_plan(),
        valid_tx_op
    );
    assert_eq!(
        cp_res.expect("valid checkpoint plan").operation_plan(),
        valid_cp_op
    );
} // storage_plan_params_try_new_refuses_contradictory_plans_and_admits_valid_plans
