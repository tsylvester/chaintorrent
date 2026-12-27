//! Unit tests covering `map_store_root_to_filesystem_scope`, `RedbStorageAdapter::try_new`,
//! `construct_redb_storage_adapter`, secret-free `Debug`, and engine-open failure confinement.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemIdentifier,
    build_filesystem_declaration,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use storage_port::declaration::{StorageIdentifier, StorageRootIdentifier};

use crate::declaration::{
    DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload,
    RedbStorageDeclarationError, RedbStorageDeclarationScopeKind, declare_redb_storage,
};
use crate::error::{
    RedbCommitPhase, RedbEngineFailureKind, RedbEngineFailureStage, RedbStorageError,
};
use crate::settings::{RedbStorageSettingsOverrides, build_redb_storage_settings};

use super::construct_redb_storage_adapter;
use super::interface::{
    ConstructRedbStorageAdapterFn, ConstructRedbStorageAdapterParams,
    ConstructRedbStorageAdapterPayload, RedbStorageAdapterConstructorParams,
    map_store_root_to_filesystem_scope,
};
use super::mock::{
    ConstructRedbStorageAdapterDepsOverrides, ConstructRedbStorageAdapterParamsOverrides,
    ConstructRedbStorageAdapterPayloadOverrides, RedbFilesystemBackingBindingOverrides,
    RedbStorageAdapterConstructorParamsOverrides, build_construct_redb_storage_adapter_deps,
    build_construct_redb_storage_adapter_params, build_construct_redb_storage_adapter_payload,
    build_redb_filesystem_backing_binding, build_redb_storage_adapter_constructor_params,
    mock_construct_redb_storage_adapter,
};
use super::storage_adapter::RedbStorageAdapter;

/// Covers: ST-02, BRANCH-MAP-STORE-ROOT-TO-FILESYSTEM-SCOPE
/// Contract: map_store_root_to_filesystem_scope projects all six ST-02 StorageRootIdentifier variants onto their exact least-authority FilesystemHolderScope counterparts.
/// Arrange: StorageRootIdentifier::ALL.
/// Act: map every variant through map_store_root_to_filesystem_scope.
/// Assert: all six projected scopes match the exact expected FilesystemHolderScope variants in order.
#[test]
fn map_store_root_to_filesystem_scope_covers_all_six_roots() {
    // Arrange
    let roots = StorageRootIdentifier::ALL;

    // Act
    let mapped = roots.map(map_store_root_to_filesystem_scope);

    // Assert
    assert_eq!(
        mapped,
        [
            FilesystemHolderScope::ConfigurationStore,
            FilesystemHolderScope::PlaintextCasStore,
            FilesystemHolderScope::CiphertextStore,
            FilesystemHolderScope::JobAndIdempotencyStore,
            FilesystemHolderScope::LogsAndMetricsStore,
            FilesystemHolderScope::TemporaryDirectory,
        ]
    );
} // map_store_root_to_filesystem_scope_covers_all_six_roots

/// Covers: ST-02, XA-03@v2, BRANCH-ADAPTER-NEW-STATIC-SCOPE-REFUSED
/// Contract: RedbStorageAdapter::try_new and construct_redb_storage_adapter refuse unnarrowed StaticFullCapability declarations with ScopeSettingsMismatch.
/// Arrange: a StaticFullCapability RedbStorageDeclaration and valid filesystem bindings.
/// Act: invoke RedbStorageAdapter::try_new and construct_redb_storage_adapter.
/// Assert: both return Err(RedbStorageError::Declaration(Box::new(ScopeSettingsMismatch { scope_kind: StaticFullCapability }))).
#[test]
fn adapter_new_refuses_static_full_capability_declaration() {
    // Arrange
    let static_decl = declare_redb_storage(
        &DeclareRedbStorageDeps {},
        DeclareRedbStorageParams {},
        DeclareRedbStoragePayload::StaticFullCapability,
    )
    .expect("static declaration succeeds")
    .declaration;
    let deps = build_construct_redb_storage_adapter_deps(
        ConstructRedbStorageAdapterDepsOverrides::default(),
    );
    let params = build_construct_redb_storage_adapter_params(
        ConstructRedbStorageAdapterParamsOverrides::default(),
    );
    let expected = RedbStorageError::Declaration(Box::new(
        RedbStorageDeclarationError::ScopeSettingsMismatch {
            scope_kind: RedbStorageDeclarationScopeKind::StaticFullCapability,
        },
    ));

    // Act
    let direct = RedbStorageAdapter::try_new(RedbStorageAdapterConstructorParams {
        declaration: static_decl.clone(),
        filesystem_bindings: deps.filesystem_bindings.clone(),
    });
    let factory = construct_redb_storage_adapter(
        &deps,
        params,
        ConstructRedbStorageAdapterPayload {
            declaration: static_decl,
        },
    );

    // Assert
    assert_eq!(direct.expect_err("static scope refused directly"), expected);
    assert_eq!(
        factory.expect_err("static scope refused by factory"),
        expected
    );
} // adapter_new_refuses_static_full_capability_declaration

/// Covers: ST-02, BRANCH-ADAPTER-NEW-MISSING-OR-MISMATCHED-FILESYSTEM-BINDING
/// Contract: RedbStorageAdapter::try_new refuses missing store-root bindings and holder-scope mismatches with StoreRootOutOfScope.
/// Arrange: HolderScoped declaration over JobStore and Configuration, one params set missing Configuration, and another binding JobStore to TemporaryDirectory.
/// Act: invoke RedbStorageAdapter::try_new on both invalid parameter sets.
/// Assert: missing Configuration returns StoreRootOutOfScope(Configuration) and mismatched JobStore returns StoreRootOutOfScope(JobStore).
#[test]
fn adapter_new_refuses_missing_or_mismatched_filesystem_binding() {
    // Arrange
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([
            StorageRootIdentifier::Configuration,
            StorageRootIdentifier::JobStore,
        ])),
        ..Default::default()
    });
    let decl = declare_redb_storage(
        &DeclareRedbStorageDeps {},
        DeclareRedbStorageParams {},
        DeclareRedbStoragePayload::HolderScoped(settings),
    )
    .expect("holder declaration succeeds")
    .declaration;
    let mut missing_params = build_redb_storage_adapter_constructor_params(
        RedbStorageAdapterConstructorParamsOverrides {
            declaration: Some(decl.clone()),
            ..Default::default()
        },
    );
    missing_params
        .filesystem_bindings
        .remove(&StorageRootIdentifier::Configuration);

    let mut wrong_scope_params = build_redb_storage_adapter_constructor_params(
        RedbStorageAdapterConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        },
    );
    let temp_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        holder_scope: Some(FilesystemHolderScope::TemporaryDirectory),
        ..Default::default()
    });
    let temp_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(temp_decl.clone()),
            ..Default::default()
        });
    wrong_scope_params.filesystem_bindings.insert(
        StorageRootIdentifier::JobStore,
        build_redb_filesystem_backing_binding(
            Arc::new(temp_sub),
            RedbFilesystemBackingBindingOverrides {
                filesystem_identifier: Some(FilesystemIdentifier::Os),
                declaration: Some(temp_decl),
            },
        ),
    );

    // Act
    let missing_result = RedbStorageAdapter::try_new(missing_params);
    let mismatch_result = RedbStorageAdapter::try_new(wrong_scope_params);

    // Assert
    assert_eq!(
        missing_result.expect_err("missing binding refused"),
        RedbStorageError::StoreRootOutOfScope {
            store_root: StorageRootIdentifier::Configuration,
        }
    );
    assert_eq!(
        mismatch_result.expect_err("mismatched scope refused"),
        RedbStorageError::StoreRootOutOfScope {
            store_root: StorageRootIdentifier::JobStore,
        }
    );
} // adapter_new_refuses_missing_or_mismatched_filesystem_binding

/// Covers: XA-03@v2, XA-04@v4, BRANCH-ADAPTER-NEW-ENGINE-OPEN-FAILURE
/// Contract: RedbStorageAdapter confines redb database-open errors into RedbStorageError::Engine with DatabaseOpen stage and PreDurableWrite phase with zero vendor type or path leakage.
/// Arrange: valid HolderScoped RedbStorageAdapterConstructorParams with a distinct database_path sentinel.
/// Act: invoke internal try_new_with_failing_open_for_test over a backend failing on initial write/open.
/// Assert: returns RedbStorageError::Engine { stage: DatabaseOpen, kind: IoFailure, phase: PreDurableWrite } and Display omits the database_path sentinel.
#[test]
fn adapter_new_confines_engine_open_failure() {
    // Arrange
    let sentinel_path = "var/lib/chaintorrent/secret_open_failure_sentinel.redb";
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        database_path: Some(sentinel_path.to_owned()),
        ..Default::default()
    });
    let decl = declare_redb_storage(
        &DeclareRedbStorageDeps {},
        DeclareRedbStorageParams {},
        DeclareRedbStoragePayload::HolderScoped(settings),
    )
    .expect("holder declaration succeeds")
    .declaration;
    let params = build_redb_storage_adapter_constructor_params(
        RedbStorageAdapterConstructorParamsOverrides {
            declaration: Some(decl),
            ..Default::default()
        },
    );

    // Act
    let err = RedbStorageAdapter::try_new_with_failing_open_for_test(params)
        .expect_err("failing storage backend must refuse database open");
    let rendered = err.to_string();

    // Assert
    assert_eq!(
        err,
        RedbStorageError::Engine {
            store_root: StorageRootIdentifier::JobStore,
            stage: RedbEngineFailureStage::DatabaseOpen,
            kind: RedbEngineFailureKind::IoFailure,
            phase: RedbCommitPhase::PreDurableWrite,
        }
    );
    assert!(!rendered.contains(sentinel_path));
} // adapter_new_confines_engine_open_failure

/// Covers: ST-02, XA-03@v2, BRANCH-ADAPTER-NEW-VALID
/// Contract: construct_redb_storage_adapter constructs a live RedbStorageAdapter exposing its declaration, formatting secret-free Debug omitting database_path, and matching ConstructRedbStorageAdapterFn alongside mock_construct_redb_storage_adapter.
/// Arrange: default ConstructRedbStorageAdapterDeps, params, and HolderScoped payload with a sentinel database_path.
/// Act: construct via construct_redb_storage_adapter and mock_construct_redb_storage_adapter through ConstructRedbStorageAdapterFn, and format Debug.
/// Assert: adapter reports StorageIdentifier::Redb and HolderScoped, Debug omits database_path and prints `"<dyn IFilesystemPort>"` on bindings, and mock succeeds.
#[test]
fn adapter_new_valid_and_debug_omits_database_path() {
    // Arrange
    let sentinel_path = "var/lib/chaintorrent/do_not_leak_in_debug.redb";
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(StorageRootIdentifier::ALL.into_iter().collect()),
        database_path: Some(sentinel_path.to_owned()),
        ..Default::default()
    });
    let decl = declare_redb_storage(
        &DeclareRedbStorageDeps {},
        DeclareRedbStorageParams {},
        DeclareRedbStoragePayload::HolderScoped(settings),
    )
    .expect("holder declaration succeeds")
    .declaration;
    let deps = build_construct_redb_storage_adapter_deps(
        ConstructRedbStorageAdapterDepsOverrides::default(),
    );
    let payload =
        build_construct_redb_storage_adapter_payload(ConstructRedbStorageAdapterPayloadOverrides {
            declaration: Some(decl.clone()),
        });
    let factory_fn: ConstructRedbStorageAdapterFn = construct_redb_storage_adapter;
    let mock_fn: ConstructRedbStorageAdapterFn = mock_construct_redb_storage_adapter;

    // Act
    let constructed = factory_fn(&deps, ConstructRedbStorageAdapterParams {}, payload.clone())
        .expect("valid holder-scoped adapter constructs");
    let mocked = mock_fn(&deps, ConstructRedbStorageAdapterParams {}, payload)
        .expect("mock factory succeeds");
    let adapter_debug = format!("{:?}", constructed.adapter);
    let deps_debug = format!("{deps:?}");

    // Assert
    assert_eq!(constructed.adapter.declaration(), &decl);
    assert_eq!(
        constructed.adapter.declaration().member_id(),
        StorageIdentifier::Redb
    );
    assert_eq!(
        mocked.adapter.declaration().scope_kind(),
        RedbStorageDeclarationScopeKind::HolderScoped
    );
    assert!(!adapter_debug.contains(sentinel_path));
    assert!(deps_debug.contains("<dyn IFilesystemPort>"));
} // adapter_new_valid_and_debug_omits_database_path
