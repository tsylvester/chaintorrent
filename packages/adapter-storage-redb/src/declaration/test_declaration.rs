//! Unit tests covering [`RedbStorageDeclaration::try_new`], accessors, monotonic
//! [`RedbStorageDeclaration::narrow_for_holder_settings`], and pre-fold
//! [`RedbStorageDeclaration::admits_plan_params`] for [`super`].

use std::collections::BTreeSet;

use storage_port::declaration::{
    StorageCheckpointForm, StorageCheckpointOperationKind, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
    StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StoragePlanParams,
    StoragePlanParamsConstructorParams, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionMode,
};

use crate::settings::{
    DEFAULT_REDB_CACHE_SIZE_BYTES, DEFAULT_REDB_CALL_DEADLINE_MILLIS, MAX_REDB_CACHE_SIZE_BYTES,
    MAX_REDB_CALL_DEADLINE_MILLIS, MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS,
    RedbStorageSettingsOverrides, build_redb_storage_settings,
};

use super::{
    REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION, RedbStorageDeclaration,
    RedbStorageDeclarationConstructorParamsOverrides, RedbStorageDeclarationError,
    RedbStorageDeclarationScopeKind, RedbStorageInnerFamilyKind, build_redb_storage_declaration,
    build_redb_storage_declaration_constructor_params,
};

fn build_custom_storage_declaration(
    overrides: impl FnOnce(&mut StorageDeclarationConstructorParams),
) -> StorageDeclaration {
    let mut params = StorageDeclarationConstructorParams {
        member_id: StorageIdentifier::Redb,
        scoped_store_roots: StorageRootIdentifier::ALL.into_iter().collect(),
        accepted_table_schemas: StorageTableSchemaForm::ALL.into_iter().collect(),
        accepted_transaction_forms: StorageTransactionForm::ALL.into_iter().collect(),
        accepted_checkpoint_forms: StorageCheckpointForm::ALL.into_iter().collect(),
        min_retained_schema_version: StorageSchemaVersion::V1,
        max_supported_schema_version: StorageSchemaVersion::V1,
        max_operations_per_transaction: REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION,
        cross_slot_relations: StorageCrossSlotRelation::ALL.into_iter().collect(),
        inner_backing: StorageInnerBackingKind::ScopedFilesystem,
        performs_irreversible_effect: true,
        finality_mode: Some(StorageFinalityMode::Resumable),
        crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
        can_raise_post_admission_refusal: true,
        refusal_can_follow_own_effect: false,
    };
    overrides(&mut params);
    let Ok(declaration) = StorageDeclaration::try_new(params) else {
        panic!("custom StorageDeclaration test fixture must satisfy storage-port invariants");
    };
    declaration
}

fn build_plan_params(operation_plan: StorageStageOperationPlan) -> StoragePlanParams {
    let Ok(plan) =
        StoragePlanParams::try_new(StoragePlanParamsConstructorParams { operation_plan })
    else {
        panic!("test StoragePlanParams fixture must satisfy storage-port invariants");
    };
    plan
}

/// Covers: XA-03@v2, SW-05@v2, BRANCH-DECLARATION-TRY-NEW-BATCH-RELATIONS-BACKING-OR-FINALITY-INVALID
/// Contract: RedbStorageDeclaration::try_new refuses any StorageDeclaration departing from REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION, omitting a required StorageCrossSlotRelation, departing from ScopedFilesystem inner backing, or violating ACID resumable finality with zero post-effect refusals.
/// Arrange: four StorageDeclaration fixtures each violating one invariant (batch ceiling 8, missing SeparateCasAndCiphertextBudgets, InnerBackingKind::None, and Compensable finality with refusal_can_follow_own_effect=true).
/// Act: invoke RedbStorageDeclaration::try_new on each mutated constructor params fixture.
/// Assert: each call returns the exact expected refusal variant (UnexpectedOperationBatchCeiling, MissingRequiredCrossSlotRelation, UnexpectedInnerBacking, InvalidFinalityContract).
#[test]
fn try_new_refuses_invalid_batch_relations_backing_and_finality() {
    // Arrange
    let low_batch_decl = build_custom_storage_declaration(|p| {
        p.max_operations_per_transaction = 8;
    });
    let missing_rel = StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets;
    let missing_rel_decl = build_custom_storage_declaration(|p| {
        p.cross_slot_relations.remove(&missing_rel);
    });
    let no_backing_decl = build_custom_storage_declaration(|p| {
        p.inner_backing = StorageInnerBackingKind::None;
    });
    let wrong_finality_decl = build_custom_storage_declaration(|p| {
        p.finality_mode = Some(StorageFinalityMode::Compensable);
        p.refusal_can_follow_own_effect = true;
    });

    // Act
    let batch_err =
        RedbStorageDeclaration::try_new(build_redb_storage_declaration_constructor_params(
            RedbStorageDeclarationConstructorParamsOverrides {
                member_declaration: Some(low_batch_decl),
                ..Default::default()
            },
        ));
    let rel_err =
        RedbStorageDeclaration::try_new(build_redb_storage_declaration_constructor_params(
            RedbStorageDeclarationConstructorParamsOverrides {
                member_declaration: Some(missing_rel_decl),
                ..Default::default()
            },
        ));
    let backing_err =
        RedbStorageDeclaration::try_new(build_redb_storage_declaration_constructor_params(
            RedbStorageDeclarationConstructorParamsOverrides {
                member_declaration: Some(no_backing_decl),
                ..Default::default()
            },
        ));
    let finality_err =
        RedbStorageDeclaration::try_new(build_redb_storage_declaration_constructor_params(
            RedbStorageDeclarationConstructorParamsOverrides {
                member_declaration: Some(wrong_finality_decl),
                ..Default::default()
            },
        ));

    // Assert
    assert_eq!(
        batch_err,
        Err(
            RedbStorageDeclarationError::UnexpectedOperationBatchCeiling {
                expected_max_operations: REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION,
                actual_max_operations: 8,
            }
        )
    );
    assert_eq!(
        rel_err,
        Err(
            RedbStorageDeclarationError::MissingRequiredCrossSlotRelation {
                missing_relation: missing_rel,
            }
        )
    );
    assert_eq!(
        backing_err,
        Err(RedbStorageDeclarationError::UnexpectedInnerBacking {
            actual_backing: StorageInnerBackingKind::None,
        })
    );
    assert_eq!(
        finality_err,
        Err(RedbStorageDeclarationError::InvalidFinalityContract)
    );
} // try_new_refuses_invalid_batch_relations_backing_and_finality

/// Covers: ST-02, XA-03@v2, BRANCH-DECLARATION-TRY-NEW-BOUNDS-OR-SCOPE-MISMATCH
/// Contract: RedbStorageDeclaration::try_new refuses out-of-bounds cache_size_bytes or call_deadline_millis, StaticFullCapability with Some(path) or non-ceiling bounds, and HolderScoped with None path or partial form sets disagreeing with scoped_store_roots.
/// Arrange: constructor params violating cache bounds, deadline bounds, StaticFullCapability path/ceiling invariants, and HolderScoped missing path and missing transaction form invariants.
/// Act: invoke RedbStorageDeclaration::try_new on each invalid params instance.
/// Assert: each call returns CacheSizeOutOfBounds, CallDeadlineOutOfBounds, or ScopeSettingsMismatch with the exact scope kind.
#[test]
fn try_new_refuses_out_of_bounds_and_scope_mismatches() {
    // Arrange
    let low_cache = build_redb_storage_declaration_constructor_params(
        RedbStorageDeclarationConstructorParamsOverrides {
            cache_size_bytes: Some(MIN_REDB_CACHE_SIZE_BYTES - 1),
            ..Default::default()
        },
    );
    let high_deadline = build_redb_storage_declaration_constructor_params(
        RedbStorageDeclarationConstructorParamsOverrides {
            call_deadline_millis: Some(MAX_REDB_CALL_DEADLINE_MILLIS + 1),
            ..Default::default()
        },
    );
    let static_with_path = build_redb_storage_declaration_constructor_params(
        RedbStorageDeclarationConstructorParamsOverrides {
            database_path: Some(Some("var/lib/chaintorrent/static.redb".to_owned())),
            ..Default::default()
        },
    );
    let static_non_ceiling = build_redb_storage_declaration_constructor_params(
        RedbStorageDeclarationConstructorParamsOverrides {
            cache_size_bytes: Some(DEFAULT_REDB_CACHE_SIZE_BYTES),
            ..Default::default()
        },
    );
    let holder_without_path = build_redb_storage_declaration_constructor_params(
        RedbStorageDeclarationConstructorParamsOverrides {
            scope_kind: Some(RedbStorageDeclarationScopeKind::HolderScoped),
            database_path: Some(None),
            ..Default::default()
        },
    );
    let partial_tx_decl = build_custom_storage_declaration(|p| {
        p.accepted_transaction_forms
            .remove(&StorageTransactionForm::ALL[0]);
    });
    let holder_partial_forms = build_redb_storage_declaration_constructor_params(
        RedbStorageDeclarationConstructorParamsOverrides {
            scope_kind: Some(RedbStorageDeclarationScopeKind::HolderScoped),
            member_declaration: Some(partial_tx_decl),
            database_path: Some(Some("var/lib/chaintorrent/partial.redb".to_owned())),
            ..Default::default()
        },
    );

    // Act
    let cache_err = RedbStorageDeclaration::try_new(low_cache);
    let deadline_err = RedbStorageDeclaration::try_new(high_deadline);
    let static_path_err = RedbStorageDeclaration::try_new(static_with_path);
    let static_ceiling_err = RedbStorageDeclaration::try_new(static_non_ceiling);
    let holder_path_err = RedbStorageDeclaration::try_new(holder_without_path);
    let holder_forms_err = RedbStorageDeclaration::try_new(holder_partial_forms);

    // Assert
    assert_eq!(
        cache_err,
        Err(RedbStorageDeclarationError::CacheSizeOutOfBounds {
            actual_bytes: MIN_REDB_CACHE_SIZE_BYTES - 1,
            min_bytes: MIN_REDB_CACHE_SIZE_BYTES,
            max_bytes: MAX_REDB_CACHE_SIZE_BYTES,
        })
    );
    assert_eq!(
        deadline_err,
        Err(RedbStorageDeclarationError::CallDeadlineOutOfBounds {
            actual_millis: MAX_REDB_CALL_DEADLINE_MILLIS + 1,
            min_millis: MIN_REDB_CALL_DEADLINE_MILLIS,
            max_millis: MAX_REDB_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        static_path_err,
        Err(RedbStorageDeclarationError::ScopeSettingsMismatch {
            scope_kind: RedbStorageDeclarationScopeKind::StaticFullCapability,
        })
    );
    assert_eq!(
        static_ceiling_err,
        Err(RedbStorageDeclarationError::ScopeSettingsMismatch {
            scope_kind: RedbStorageDeclarationScopeKind::StaticFullCapability,
        })
    );
    assert_eq!(
        holder_path_err,
        Err(RedbStorageDeclarationError::ScopeSettingsMismatch {
            scope_kind: RedbStorageDeclarationScopeKind::HolderScoped,
        })
    );
    assert_eq!(
        holder_forms_err,
        Err(RedbStorageDeclarationError::ScopeSettingsMismatch {
            scope_kind: RedbStorageDeclarationScopeKind::HolderScoped,
        })
    );
} // try_new_refuses_out_of_bounds_and_scope_mismatches

/// Covers: XA-03@v2, SW-05@v2, ST-02, BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS
/// Contract: RedbStorageDeclaration::try_new constructs an immutable declaration when all invariants hold and exposes exact values through every read-only accessor including declared_inner_families == { Filesystem }.
/// Arrange: valid StaticFullCapability constructor params built via build_redb_storage_declaration_constructor_params.
/// Act: construct RedbStorageDeclaration::try_new and read all seven accessors.
/// Assert: every accessor returns its exact stored value and declared_inner_families returns { RedbStorageInnerFamilyKind::Filesystem }.
#[test]
fn try_new_valid_exposes_all_accessors() {
    // Arrange
    let params = build_redb_storage_declaration_constructor_params(Default::default());
    let expected_member = params.member_declaration.clone();

    // Act
    let result = RedbStorageDeclaration::try_new(params);

    // Assert
    let Ok(decl) = result else {
        panic!("valid constructor params must succeed");
    };
    assert_eq!(
        decl.scope_kind(),
        RedbStorageDeclarationScopeKind::StaticFullCapability
    );
    assert_eq!(decl.member_id(), StorageIdentifier::Redb);
    assert_eq!(decl.member_declaration(), &expected_member);
    assert_eq!(decl.database_path(), None);
    assert_eq!(decl.cache_size_bytes(), MAX_REDB_CACHE_SIZE_BYTES);
    assert_eq!(decl.call_deadline_millis(), MAX_REDB_CALL_DEADLINE_MILLIS);
    assert_eq!(
        decl.declared_inner_families(),
        BTreeSet::from([RedbStorageInnerFamilyKind::Filesystem])
    );
} // try_new_valid_exposes_all_accessors

/// Covers: ST-02, XA-03@v2, BRANCH-NARROW-FOR-HOLDER-SETTINGS-WIDENING-OR-PATH-REFUSAL, BRANCH-NARROW-FOR-HOLDER-SETTINGS-NO-TABLE-SCHEMAS, BRANCH-NARROW-FOR-HOLDER-SETTINGS-VALID
/// Contract: narrow_for_holder_settings enforces monotonic root, cache, deadline, and database_path narrowing, refuses Temporary-only root scopes with NoTableSchemasForScopedStoreRoots, and succeeds when narrowing monotonically to table-owning roots.
/// Arrange: a holder-scoped parent declaration on {Configuration, JobStore} with DEFAULT bounds and path "var/lib/chaintorrent/parent.redb", plus child settings attempting root widening, cache widening, deadline widening, path repointing, Temporary-only roots, and valid monotonic narrowing to {JobStore}.
/// Act: invoke parent.narrow_for_holder_settings on each child settings fixture and static_full.narrow_for_holder_settings on Temporary-only settings.
/// Assert: widening/repointing attempts fail with StoreRootScopeWideningRefused, CacheSizeWideningRefused, CallDeadlineWideningRefused, and DatabasePathNarrowingMismatch; Temporary-only fails with NoTableSchemasForScopedStoreRoots; monotonic child succeeds with narrowed roots and bounds.
#[test]
fn narrow_for_holder_settings_enforces_monotonic_least_authority() {
    // Arrange
    let static_decl = build_redb_storage_declaration(Default::default());
    let parent_path = "var/lib/chaintorrent/parent.redb";
    let parent_settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([
            StorageRootIdentifier::Configuration,
            StorageRootIdentifier::JobStore,
        ])),
        database_path: Some(parent_path.to_owned()),
        cache_size_bytes: Some(DEFAULT_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: Some(DEFAULT_REDB_CALL_DEADLINE_MILLIS),
    });
    let Ok(parent) = static_decl.narrow_for_holder_settings(&parent_settings) else {
        panic!("parent holder narrowing must succeed");
    };

    let widen_root = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([
            StorageRootIdentifier::JobStore,
            StorageRootIdentifier::OwnedCiphertext,
        ])),
        database_path: Some(parent_path.to_owned()),
        cache_size_bytes: Some(DEFAULT_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: Some(DEFAULT_REDB_CALL_DEADLINE_MILLIS),
    });
    let widen_cache = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        database_path: Some(parent_path.to_owned()),
        cache_size_bytes: Some(MAX_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: Some(DEFAULT_REDB_CALL_DEADLINE_MILLIS),
    });
    let widen_deadline = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        database_path: Some(parent_path.to_owned()),
        cache_size_bytes: Some(DEFAULT_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: Some(MAX_REDB_CALL_DEADLINE_MILLIS),
    });
    let repoint_path = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        database_path: Some("var/lib/chaintorrent/other.redb".to_owned()),
        cache_size_bytes: Some(DEFAULT_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: Some(DEFAULT_REDB_CALL_DEADLINE_MILLIS),
    });
    let temp_only = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::Temporary])),
        database_path: Some(parent_path.to_owned()),
        ..Default::default()
    });
    let valid_child = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        database_path: Some(parent_path.to_owned()),
        cache_size_bytes: Some(MIN_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: Some(MIN_REDB_CALL_DEADLINE_MILLIS),
    });

    // Act
    let root_err = parent.narrow_for_holder_settings(&widen_root);
    let cache_err = parent.narrow_for_holder_settings(&widen_cache);
    let deadline_err = parent.narrow_for_holder_settings(&widen_deadline);
    let path_err = parent.narrow_for_holder_settings(&repoint_path);
    let temp_err = static_decl.narrow_for_holder_settings(&temp_only);
    let child_ok = parent.narrow_for_holder_settings(&valid_child);

    // Assert
    assert_eq!(
        root_err,
        Err(RedbStorageDeclarationError::StoreRootScopeWideningRefused {
            disallowed_root: StorageRootIdentifier::OwnedCiphertext,
        })
    );
    assert_eq!(
        cache_err,
        Err(RedbStorageDeclarationError::CacheSizeWideningRefused {
            parent_cache_size_bytes: DEFAULT_REDB_CACHE_SIZE_BYTES,
            requested_cache_size_bytes: MAX_REDB_CACHE_SIZE_BYTES,
        })
    );
    assert_eq!(
        deadline_err,
        Err(RedbStorageDeclarationError::CallDeadlineWideningRefused {
            parent_deadline_millis: DEFAULT_REDB_CALL_DEADLINE_MILLIS,
            requested_deadline_millis: MAX_REDB_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        path_err,
        Err(RedbStorageDeclarationError::DatabasePathNarrowingMismatch)
    );
    assert_eq!(
        temp_err,
        Err(RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots)
    );
    let Ok(narrowed) = child_ok else {
        panic!("monotonic child narrowing must succeed");
    };
    assert_eq!(
        narrowed.scope_kind(),
        RedbStorageDeclarationScopeKind::HolderScoped
    );
    assert_eq!(
        narrowed.member_declaration().scoped_store_roots(),
        &BTreeSet::from([StorageRootIdentifier::JobStore])
    );
    assert_eq!(narrowed.database_path(), Some(parent_path));
    assert_eq!(narrowed.cache_size_bytes(), MIN_REDB_CACHE_SIZE_BYTES);
    assert_eq!(
        narrowed.call_deadline_millis(),
        MIN_REDB_CALL_DEADLINE_MILLIS
    );
} // narrow_for_holder_settings_enforces_monotonic_least_authority

/// Covers: ST-02, SW-05@v2, XA-03@v2, BRANCH-ADMITS-PLAN-PARAMS-TRANSACTION-REFUSED, BRANCH-ADMITS-PLAN-PARAMS-CHECKPOINT-REFUSED, BRANCH-ADMITS-PLAN-PARAMS-VALID
/// Contract: admits_plan_params admits transaction and checkpoint plans inside the declaration's scoped roots and form sets, and refuses out-of-scope store roots for both transaction and checkpoint plans with PlanStoreRootOutOfScope.
/// Arrange: a JobStore-only holder-scoped declaration, valid JobStore transaction and checkpoint StoragePlanParams, and out-of-scope PlaintextCas transaction and checkpoint StoragePlanParams.
/// Act: invoke admits_plan_params on all four stage plans.
/// Assert: JobStore transaction and checkpoint plans return Ok(()), while PlaintextCas transaction and checkpoint plans return Err(PlanStoreRootOutOfScope { store_root: PlaintextCas }).
#[test]
fn admits_plan_params_enforces_holder_scope_for_transactions_and_checkpoints() {
    // Arrange
    let static_decl = build_redb_storage_declaration(Default::default());
    let job_only_settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        ..Default::default()
    });
    let Ok(job_decl) = static_decl.narrow_for_holder_settings(&job_only_settings) else {
        panic!("JobStore holder narrowing must succeed");
    };

    let valid_tx_plan = build_plan_params(StorageStageOperationPlan::Transaction {
        expected_table_schema: StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        },
        required_mode: StorageTransactionMode::ReadWriteAtomic,
        requires_fencing_token: true,
        max_batch_operations: REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION,
    });
    let valid_cp_plan = build_plan_params(StorageStageOperationPlan::Checkpoint {
        target_store_root: StorageRootIdentifier::JobStore,
        operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
        source_or_active_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    });
    let out_of_scope_tx_plan = build_plan_params(StorageStageOperationPlan::Transaction {
        expected_table_schema: StorageTableSchemaForm::CasIndex {
            schema_version: StorageSchemaVersion::V1,
        },
        required_mode: StorageTransactionMode::ReadOnlySnapshot,
        requires_fencing_token: false,
        max_batch_operations: 4,
    });
    let out_of_scope_cp_plan = build_plan_params(StorageStageOperationPlan::Checkpoint {
        target_store_root: StorageRootIdentifier::PlaintextCas,
        operation_kind: StorageCheckpointOperationKind::VerifyCheckpointIntegrity,
        source_or_active_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    });

    // Act
    let valid_tx = job_decl.admits_plan_params(&valid_tx_plan);
    let valid_cp = job_decl.admits_plan_params(&valid_cp_plan);
    let refused_tx = job_decl.admits_plan_params(&out_of_scope_tx_plan);
    let refused_cp = job_decl.admits_plan_params(&out_of_scope_cp_plan);

    // Assert
    assert_eq!(valid_tx, Ok(()));
    assert_eq!(valid_cp, Ok(()));
    assert_eq!(
        refused_tx,
        Err(RedbStorageDeclarationError::PlanStoreRootOutOfScope {
            store_root: StorageRootIdentifier::PlaintextCas,
        })
    );
    assert_eq!(
        refused_cp,
        Err(RedbStorageDeclarationError::PlanStoreRootOutOfScope {
            store_root: StorageRootIdentifier::PlaintextCas,
        })
    );
} // admits_plan_params_enforces_holder_scope_for_transactions_and_checkpoints
