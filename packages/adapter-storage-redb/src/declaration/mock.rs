//! Reusable `test-support` builders, production-typed function mock, and deterministic seeded
//! `proptest` declaration generator for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::sample;
use storage_port::declaration::{
    StorageCheckpointForm, StorageCrashRepetitionBehavior, StorageCrossSlotRelation,
    StorageDeclaration, StorageDeclarationConstructorParams, StorageFinalityMode,
    StorageIdentifier, StorageInnerBackingKind, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::{
    DEFAULT_REDB_CACHE_SIZE_BYTES, DEFAULT_REDB_CALL_DEADLINE_MILLIS, MAX_REDB_CACHE_SIZE_BYTES,
    MAX_REDB_CALL_DEADLINE_MILLIS, MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS,
    RedbStorageSettingsOverrides, build_redb_storage_settings,
};

use super::interface::{
    DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload,
    DeclareRedbStorageReturn, DeclareRedbStorageSuccessReturn,
    REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION, RedbStorageDeclaration,
    RedbStorageDeclarationConstructorParams, RedbStorageDeclarationScopeKind,
};

const TABLE_OWNING_STORE_ROOTS: [StorageRootIdentifier; 5] = [
    StorageRootIdentifier::Configuration,
    StorageRootIdentifier::PlaintextCas,
    StorageRootIdentifier::OwnedCiphertext,
    StorageRootIdentifier::JobStore,
    StorageRootIdentifier::LogsAndMetrics,
];

fn build_full_catalog_member_declaration() -> StorageDeclaration {
    StorageDeclaration::try_new(StorageDeclarationConstructorParams {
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
    })
    .expect("full catalog StorageDeclaration satisfies all storage-port declaration invariants")
}

/// Optional field overrides for [`build_declare_redb_storage_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareRedbStorageDepsOverrides {}

/// Builds a valid fieldless [`DeclareRedbStorageDeps`] instance.
#[must_use]
pub const fn build_declare_redb_storage_deps(
    overrides: DeclareRedbStorageDepsOverrides,
) -> DeclareRedbStorageDeps {
    let DeclareRedbStorageDepsOverrides {} = overrides;
    DeclareRedbStorageDeps {}
}

/// Optional field overrides for [`build_declare_redb_storage_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareRedbStorageParamsOverrides {}

/// Builds a valid fieldless [`DeclareRedbStorageParams`] instance.
#[must_use]
pub const fn build_declare_redb_storage_params(
    overrides: DeclareRedbStorageParamsOverrides,
) -> DeclareRedbStorageParams {
    let DeclareRedbStorageParamsOverrides {} = overrides;
    DeclareRedbStorageParams {}
}

/// Optional field overrides for [`build_redb_storage_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbStorageDeclarationConstructorParamsOverrides {
    /// Optional replacement scope kind.
    pub scope_kind: Option<RedbStorageDeclarationScopeKind>,
    /// Optional replacement upstream [`StorageDeclaration`].
    pub member_declaration: Option<StorageDeclaration>,
    /// Optional replacement optional database path (`Some(None)` clears path; `Some(Some(path))` sets path).
    pub database_path: Option<Option<String>>,
    /// Optional replacement page-cache size in bytes.
    pub cache_size_bytes: Option<u64>,
    /// Optional replacement operational call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
}

/// Builds valid [`RedbStorageDeclarationConstructorParams`] defaulting to the unnarrowed `StaticFullCapability` catalog ceiling.
#[must_use]
pub fn build_redb_storage_declaration_constructor_params(
    overrides: RedbStorageDeclarationConstructorParamsOverrides,
) -> RedbStorageDeclarationConstructorParams {
    RedbStorageDeclarationConstructorParams {
        scope_kind: overrides
            .scope_kind
            .unwrap_or(RedbStorageDeclarationScopeKind::StaticFullCapability),
        member_declaration: overrides
            .member_declaration
            .unwrap_or_else(build_full_catalog_member_declaration),
        database_path: overrides.database_path.unwrap_or(None),
        cache_size_bytes: overrides
            .cache_size_bytes
            .unwrap_or(MAX_REDB_CACHE_SIZE_BYTES),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(MAX_REDB_CALL_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_redb_storage_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbStorageDeclarationOverrides {
    /// Optional replacement scope kind.
    pub scope_kind: Option<RedbStorageDeclarationScopeKind>,
    /// Optional replacement upstream [`StorageDeclaration`].
    pub member_declaration: Option<StorageDeclaration>,
    /// Optional replacement optional database path (`Some(None)` clears path; `Some(Some(path))` sets path).
    pub database_path: Option<Option<String>>,
    /// Optional replacement page-cache size in bytes.
    pub cache_size_bytes: Option<u64>,
    /// Optional replacement operational call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a validated [`RedbStorageDeclaration`] through [`RedbStorageDeclaration::try_new`].
#[must_use]
pub fn build_redb_storage_declaration(
    overrides: RedbStorageDeclarationOverrides,
) -> RedbStorageDeclaration {
    let params = build_redb_storage_declaration_constructor_params(
        RedbStorageDeclarationConstructorParamsOverrides {
            scope_kind: overrides.scope_kind,
            member_declaration: overrides.member_declaration,
            database_path: overrides.database_path,
            cache_size_bytes: overrides.cache_size_bytes,
            call_deadline_millis: overrides.call_deadline_millis,
        },
    );
    RedbStorageDeclaration::try_new(params)
        .expect("built RedbStorageDeclarationOverrides satisfy all declaration invariants")
}

/// Optional field overrides for [`build_declare_redb_storage_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareRedbStorageSuccessReturnOverrides {
    /// Optional replacement [`RedbStorageDeclaration`].
    pub declaration: Option<RedbStorageDeclaration>,
}

/// Builds a valid [`DeclareRedbStorageSuccessReturn`] instance.
#[must_use]
pub fn build_declare_redb_storage_success_return(
    overrides: DeclareRedbStorageSuccessReturnOverrides,
) -> DeclareRedbStorageSuccessReturn {
    DeclareRedbStorageSuccessReturn {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_redb_storage_declaration(Default::default())),
    }
}

/// Production-typed function mock implementing [`super::DeclareRedbStorageFn`] and returning a built static full-capability declaration.
pub fn mock_declare_redb_storage(
    _deps: &DeclareRedbStorageDeps,
    _params: DeclareRedbStorageParams,
    _payload: DeclareRedbStoragePayload,
) -> DeclareRedbStorageReturn {
    Ok(build_declare_redb_storage_success_return(Default::default()))
}

fn arb_table_owning_store_roots() -> BoxedStrategy<BTreeSet<StorageRootIdentifier>> {
    let required_table_roots = collection::btree_set(
        sample::select(TABLE_OWNING_STORE_ROOTS.to_vec()),
        1..=TABLE_OWNING_STORE_ROOTS.len(),
    );
    (required_table_roots, proptest::bool::ANY)
        .prop_map(|(mut roots, include_temporary)| {
            if include_temporary {
                roots.insert(StorageRootIdentifier::Temporary);
            }
            roots
        })
        .boxed()
}

fn arb_holder_database_path() -> BoxedStrategy<String> {
    prop_oneof![
        Just("var/lib/chaintorrent/storage.redb".to_owned()),
        Just("var/lib/chaintorrent/holder.redb".to_owned()),
        "[a-z0-9_-]{1,10}".prop_map(|name| format!("var/lib/chaintorrent/{name}.redb")),
    ]
    .boxed()
}

fn arb_cache_size_bytes() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_REDB_CACHE_SIZE_BYTES),
        Just(DEFAULT_REDB_CACHE_SIZE_BYTES),
        Just(MAX_REDB_CACHE_SIZE_BYTES),
        MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES,
    ]
    .boxed()
}

fn arb_call_deadline_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_REDB_CALL_DEADLINE_MILLIS),
        Just(DEFAULT_REDB_CALL_DEADLINE_MILLIS),
        Just(MAX_REDB_CALL_DEADLINE_MILLIS),
        MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS,
    ]
    .boxed()
}

/// Deterministic seeded `proptest` strategy generating both `StaticFullCapability` and `HolderScoped` [`RedbStorageDeclaration`] instances across table-owning `ST-02` `StorageRootIdentifier` subsets.
pub fn arb_redb_storage_declaration() -> BoxedStrategy<RedbStorageDeclaration> {
    let static_full = Just(()).prop_map(|()| {
        let deps = build_declare_redb_storage_deps(Default::default());
        let params = build_declare_redb_storage_params(Default::default());
        super::declare_redb_storage(
            &deps,
            params,
            DeclareRedbStoragePayload::StaticFullCapability,
        )
        .expect("static full-capability redb storage declaration always succeeds")
        .declaration
    });
    let holder_scoped = (
        arb_table_owning_store_roots(),
        arb_holder_database_path(),
        arb_cache_size_bytes(),
        arb_call_deadline_millis(),
    )
        .prop_map(|(roots, path, cache_size_bytes, call_deadline_millis)| {
            let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
                scoped_store_roots: Some(roots),
                database_path: Some(path),
                cache_size_bytes: Some(cache_size_bytes),
                call_deadline_millis: Some(call_deadline_millis),
            });
            let deps = build_declare_redb_storage_deps(Default::default());
            let params = build_declare_redb_storage_params(Default::default());
            super::declare_redb_storage(
                &deps,
                params,
                DeclareRedbStoragePayload::HolderScoped(settings),
            )
            .expect("holder-scoped redb storage declaration with table-owning roots succeeds")
            .declaration
        });
    prop_oneof![static_full, holder_scoped].boxed()
}
