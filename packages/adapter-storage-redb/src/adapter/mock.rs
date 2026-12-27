//! Reusable `test-support` `*Overrides` structs, `build_*` builders, `StorageCallDeps` wiring
//! helper, and production-typed function mock [`mock_construct_redb_storage_adapter`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemDeclarationOverrides, FilesystemHolderScope,
    FilesystemIdentifier, build_filesystem_declaration,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParamsOverrides, StorageRegisteredMemberOverrides,
    build_storage_call_deps, build_storage_registered_member,
};
use storage_port::declaration::StorageRootIdentifier;

use crate::declaration::{
    DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload,
    RedbStorageDeclaration, declare_redb_storage,
};
use crate::settings::{RedbStorageSettingsOverrides, build_redb_storage_settings};

use super::interface::{
    ConstructRedbStorageAdapterDeps, ConstructRedbStorageAdapterParams,
    ConstructRedbStorageAdapterPayload, ConstructRedbStorageAdapterReturn,
    ConstructRedbStorageAdapterSuccessReturn, RedbFilesystemBackingBinding,
    RedbStorageAdapterConstructorParams, SharedFilesystemPort, map_store_root_to_filesystem_scope,
};
use super::storage_adapter::RedbStorageAdapter;

fn build_default_holder_scoped_declaration() -> RedbStorageDeclaration {
    let settings = build_redb_storage_settings(RedbStorageSettingsOverrides {
        scoped_store_roots: Some(
            StorageRootIdentifier::ALL
                .into_iter()
                .collect::<BTreeSet<_>>(),
        ),
        ..Default::default()
    });
    declare_redb_storage(
        &DeclareRedbStorageDeps {},
        DeclareRedbStorageParams {},
        DeclareRedbStoragePayload::HolderScoped(settings),
    )
    .expect("default all-root HolderScoped RedbStorageDeclaration is valid")
    .declaration
}

fn build_default_filesystem_bindings_for_declaration(
    declaration: &RedbStorageDeclaration,
) -> BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding> {
    let mut bindings = BTreeMap::new();
    for &store_root in declaration.member_declaration().scoped_store_roots() {
        let holder_scope = map_store_root_to_filesystem_scope(store_root);
        let fs_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
            identifier: Some(FilesystemIdentifier::Os),
            holder_scope: Some(holder_scope),
            ..Default::default()
        });
        let substitute =
            build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(fs_decl.clone()),
                ..Default::default()
            });
        bindings.insert(
            store_root,
            RedbFilesystemBackingBinding {
                filesystem_identifier: FilesystemIdentifier::Os,
                declaration: fs_decl,
                port: Arc::new(substitute),
            },
        );
    }
    bindings
}

/// Optional field overrides for [`build_redb_filesystem_backing_binding`] (taking handed `port` ahead of overrides).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbFilesystemBackingBindingOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub filesystem_identifier: Option<FilesystemIdentifier>,
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds a valid [`RedbFilesystemBackingBinding`] pairing the handed [`SharedFilesystemPort`] with
/// its [`FilesystemIdentifier`] and [`FilesystemDeclaration`].
#[must_use]
pub fn build_redb_filesystem_backing_binding(
    port: SharedFilesystemPort,
    overrides: RedbFilesystemBackingBindingOverrides,
) -> RedbFilesystemBackingBinding {
    let filesystem_identifier = overrides
        .filesystem_identifier
        .unwrap_or(FilesystemIdentifier::Os);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_filesystem_declaration(FilesystemDeclarationOverrides {
            identifier: Some(filesystem_identifier),
            holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
            ..Default::default()
        })
    });
    RedbFilesystemBackingBinding {
        filesystem_identifier,
        declaration,
        port,
    }
}

/// Optional field overrides for [`build_redb_storage_adapter_constructor_params`], [`build_redb_storage_adapter`],
/// and [`build_redb_storage_call_deps`].
#[derive(Clone, Default)]
pub struct RedbStorageAdapterConstructorParamsOverrides {
    /// Optional replacement `HolderScoped` [`RedbStorageDeclaration`].
    pub declaration: Option<RedbStorageDeclaration>,
    /// Optional replacement [`StorageRootIdentifier`]-keyed filesystem bindings.
    pub filesystem_bindings: Option<BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding>>,
}

impl Debug for RedbStorageAdapterConstructorParamsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbStorageAdapterConstructorParamsOverrides")
            .field("has_declaration", &self.declaration.is_some())
            .field(
                "has_filesystem_bindings",
                &self.filesystem_bindings.is_some(),
            )
            .finish()
    }
}

/// Builds valid [`RedbStorageAdapterConstructorParams`] wiring [`filesystem_port::port_substitute::FilesystemPortSubstitute`]
/// across all admitted `ST-02` store roots.
#[must_use]
pub fn build_redb_storage_adapter_constructor_params(
    overrides: RedbStorageAdapterConstructorParamsOverrides,
) -> RedbStorageAdapterConstructorParams {
    let declaration = overrides
        .declaration
        .unwrap_or_else(build_default_holder_scoped_declaration);
    let filesystem_bindings = overrides
        .filesystem_bindings
        .unwrap_or_else(|| build_default_filesystem_bindings_for_declaration(&declaration));
    RedbStorageAdapterConstructorParams {
        declaration,
        filesystem_bindings,
    }
}

/// Builds a real [`RedbStorageAdapter`] through [`RedbStorageAdapter::try_new`] backed by
/// [`filesystem_port::port_substitute::FilesystemPortSubstitute`] across admitted `ST-02` store roots.
#[must_use]
pub fn build_redb_storage_adapter(
    overrides: RedbStorageAdapterConstructorParamsOverrides,
) -> RedbStorageAdapter {
    RedbStorageAdapter::try_new(build_redb_storage_adapter_constructor_params(overrides))
        .expect("built RedbStorageAdapterConstructorParams construct a valid RedbStorageAdapter")
}

/// Optional field overrides for [`build_construct_redb_storage_adapter_deps`].
#[derive(Clone, Default)]
pub struct ConstructRedbStorageAdapterDepsOverrides {
    /// Optional replacement [`StorageRootIdentifier`]-keyed filesystem bindings.
    pub filesystem_bindings: Option<BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding>>,
}

impl Debug for ConstructRedbStorageAdapterDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstructRedbStorageAdapterDepsOverrides")
            .field(
                "has_filesystem_bindings",
                &self.filesystem_bindings.is_some(),
            )
            .finish()
    }
}

/// Builds valid [`ConstructRedbStorageAdapterDeps`] wired across all six `ST-02` store roots.
#[must_use]
pub fn build_construct_redb_storage_adapter_deps(
    overrides: ConstructRedbStorageAdapterDepsOverrides,
) -> ConstructRedbStorageAdapterDeps {
    let default_decl = build_default_holder_scoped_declaration();
    ConstructRedbStorageAdapterDeps {
        filesystem_bindings: overrides
            .filesystem_bindings
            .unwrap_or_else(|| build_default_filesystem_bindings_for_declaration(&default_decl)),
    }
}

/// Optional field overrides for [`build_construct_redb_storage_adapter_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructRedbStorageAdapterParamsOverrides {}

/// Builds valid fieldless [`ConstructRedbStorageAdapterParams`].
#[must_use]
pub const fn build_construct_redb_storage_adapter_params(
    overrides: ConstructRedbStorageAdapterParamsOverrides,
) -> ConstructRedbStorageAdapterParams {
    let ConstructRedbStorageAdapterParamsOverrides {} = overrides;
    ConstructRedbStorageAdapterParams {}
}

/// Optional field overrides for [`build_construct_redb_storage_adapter_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConstructRedbStorageAdapterPayloadOverrides {
    /// Optional replacement `HolderScoped` [`RedbStorageDeclaration`].
    pub declaration: Option<RedbStorageDeclaration>,
}

/// Builds valid [`ConstructRedbStorageAdapterPayload`] defaulting to an all-root `HolderScoped` declaration.
#[must_use]
pub fn build_construct_redb_storage_adapter_payload(
    overrides: ConstructRedbStorageAdapterPayloadOverrides,
) -> ConstructRedbStorageAdapterPayload {
    ConstructRedbStorageAdapterPayload {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_holder_scoped_declaration),
    }
}

/// Optional field overrides for [`build_construct_redb_storage_adapter_success_return`].
#[derive(Default)]
pub struct ConstructRedbStorageAdapterSuccessReturnOverrides {
    /// Optional replacement constructed [`RedbStorageAdapter`].
    pub adapter: Option<RedbStorageAdapter>,
}

impl Debug for ConstructRedbStorageAdapterSuccessReturnOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstructRedbStorageAdapterSuccessReturnOverrides")
            .field("has_adapter", &self.adapter.is_some())
            .finish()
    }
}

/// Builds a valid [`ConstructRedbStorageAdapterSuccessReturn`] wrapping a constructed [`RedbStorageAdapter`].
#[must_use]
pub fn build_construct_redb_storage_adapter_success_return(
    overrides: ConstructRedbStorageAdapterSuccessReturnOverrides,
) -> ConstructRedbStorageAdapterSuccessReturn {
    ConstructRedbStorageAdapterSuccessReturn {
        adapter: overrides
            .adapter
            .unwrap_or_else(|| build_redb_storage_adapter(Default::default())),
    }
}

/// Production-typed function mock matching [`super::ConstructRedbStorageAdapterFn`] with zero extra
/// parameters and zero call-recording state.
pub fn mock_construct_redb_storage_adapter(
    _deps: &ConstructRedbStorageAdapterDeps,
    _params: ConstructRedbStorageAdapterParams,
    _payload: ConstructRedbStorageAdapterPayload,
) -> ConstructRedbStorageAdapterReturn {
    Ok(build_construct_redb_storage_adapter_success_return(
        ConstructRedbStorageAdapterSuccessReturnOverrides::default(),
    ))
}

/// Registers a constructed [`RedbStorageAdapter`] into [`StorageCallDeps`] from [`storage_port::call`].
#[must_use]
pub fn build_redb_storage_call_deps(
    overrides: RedbStorageAdapterConstructorParamsOverrides,
) -> StorageCallDeps {
    let adapter = build_redb_storage_adapter(overrides);
    let member_declaration = adapter.declaration().member_declaration().clone();
    let registered = build_storage_registered_member(
        Arc::new(adapter),
        StorageRegisteredMemberOverrides {
            declaration: Some(member_declaration),
        },
    );
    build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(vec![registered]),
    })
}
