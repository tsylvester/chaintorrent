//! Canonical instrumentation target constant, injected filesystem-backing bindings, pure `ST-02`
//! store-root scope mapping, constructor parameter types, and four-slot factory signature aliases
//! for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemHolderScope, FilesystemIdentifier,
};
use filesystem_port::port::IFilesystemPort;
use storage_port::declaration::StorageRootIdentifier;

use crate::declaration::RedbStorageDeclaration;
use crate::error::RedbStorageError;

use super::storage_adapter::RedbStorageAdapter;

/// Canonical `tracing` target emitted on every `adapter-storage-redb` span and structured event (`RO-04`, `RO-05@v2`).
pub const REDB_STORAGE_TRACING_TARGET: &str = "adapter_storage_redb::adapter";

/// Shared dynamically dispatchable [`IFilesystemPort`] collaborator handle injected into [`RedbStorageAdapter`].
pub type SharedFilesystemPort = Arc<dyn IFilesystemPort>;

/// Two-arm construction return alias for [`RedbStorageAdapter::try_new`].
pub type RedbStorageAdapterTryNewReturn = Result<RedbStorageAdapter, RedbStorageError>;

/// Injected least-authority filesystem-port backing binding pairing a [`FilesystemIdentifier`],
/// its pre-fold [`FilesystemDeclaration`], and its [`SharedFilesystemPort`] handle (`ST-02`).
#[derive(Clone)]
pub struct RedbFilesystemBackingBinding {
    /// Selected inner `filesystem-port` member identifier matching `declaration.identifier()`.
    pub filesystem_identifier: FilesystemIdentifier,
    /// Pre-fold holder-scoped [`FilesystemDeclaration`] aligned with the bound `ST-02` store root.
    pub declaration: FilesystemDeclaration,
    /// Shared dynamically dispatchable [`IFilesystemPort`] collaborator handle.
    pub port: SharedFilesystemPort,
}

impl Debug for RedbFilesystemBackingBinding {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedbFilesystemBackingBinding")
            .field("filesystem_identifier", &self.filesystem_identifier)
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IFilesystemPort>")
            .finish()
    }
}

/// Constructor parameters for [`RedbStorageAdapter::try_new`] pairing an admitted `HolderScoped`
/// [`RedbStorageDeclaration`] with deterministic [`StorageRootIdentifier`]-keyed filesystem bindings (`ST-02`).
#[derive(Clone)]
pub struct RedbStorageAdapterConstructorParams {
    /// Holder-narrowed [`RedbStorageDeclaration`] carrying admitted store roots, `database_path`,
    /// `cache_size_bytes`, and `call_deadline_millis`.
    pub declaration: RedbStorageDeclaration,
    /// Deterministic `BTreeMap` binding every admitted [`StorageRootIdentifier`] to its least-authority
    /// [`RedbFilesystemBackingBinding`].
    pub filesystem_bindings: BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding>,
}

impl Debug for RedbStorageAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let bound_roots: Vec<&'static str> = self
            .filesystem_bindings
            .keys()
            .map(|root| root.name())
            .collect();
        f.debug_struct("RedbStorageAdapterConstructorParams")
            .field("scope_kind", &self.declaration.scope_kind())
            .field("member_declaration", self.declaration.member_declaration())
            .field("cache_size_bytes", &self.declaration.cache_size_bytes())
            .field(
                "call_deadline_millis",
                &self.declaration.call_deadline_millis(),
            )
            .field("bound_store_roots", &bound_roots)
            .finish()
    }
}

/// Pure total `ST-02` store-root scope mapping projecting every closed [`StorageRootIdentifier`]
/// onto its exact least-authority [`FilesystemHolderScope`].
///
/// # Examples
///
/// ```
/// // Covers: ST-02, BRANCH-MAP-STORE-ROOT-TO-FILESYSTEM-SCOPE
/// // Contract: map_store_root_to_filesystem_scope exhaustively projects all six ST-02 StorageRootIdentifier variants onto their exact least-authority FilesystemHolderScope counterparts.
/// // Arrange: all six closed variants in StorageRootIdentifier::ALL.
/// // Act: map each variant through map_store_root_to_filesystem_scope.
/// // Assert: the projected scopes match ConfigurationStore, PlaintextCasStore, CiphertextStore, JobAndIdempotencyStore, LogsAndMetricsStore, and TemporaryDirectory.
/// use adapter_storage_redb::adapter::map_store_root_to_filesystem_scope;
/// use filesystem_port::declaration::FilesystemHolderScope;
/// use storage_port::declaration::StorageRootIdentifier;
///
/// // Arrange
/// let roots = StorageRootIdentifier::ALL;
///
/// // Act
/// let scopes = roots.map(map_store_root_to_filesystem_scope);
///
/// // Assert
/// assert_eq!(
///     scopes,
///     [
///         FilesystemHolderScope::ConfigurationStore,
///         FilesystemHolderScope::PlaintextCasStore,
///         FilesystemHolderScope::CiphertextStore,
///         FilesystemHolderScope::JobAndIdempotencyStore,
///         FilesystemHolderScope::LogsAndMetricsStore,
///         FilesystemHolderScope::TemporaryDirectory,
///     ]
/// );
/// ```
#[must_use]
pub const fn map_store_root_to_filesystem_scope(
    store_root: StorageRootIdentifier,
) -> FilesystemHolderScope {
    match store_root {
        StorageRootIdentifier::Configuration => FilesystemHolderScope::ConfigurationStore,
        StorageRootIdentifier::PlaintextCas => FilesystemHolderScope::PlaintextCasStore,
        StorageRootIdentifier::OwnedCiphertext => FilesystemHolderScope::CiphertextStore,
        StorageRootIdentifier::JobStore => FilesystemHolderScope::JobAndIdempotencyStore,
        StorageRootIdentifier::LogsAndMetrics => FilesystemHolderScope::LogsAndMetricsStore,
        StorageRootIdentifier::Temporary => FilesystemHolderScope::TemporaryDirectory,
    }
}

/// Collaborator dependency slot for [`super::construct_redb_storage_adapter`] holding deterministic
/// [`StorageRootIdentifier`]-keyed filesystem backing bindings (`ST-02`).
#[derive(Clone)]
pub struct ConstructRedbStorageAdapterDeps {
    /// Deterministic `BTreeMap` of least-authority [`RedbFilesystemBackingBinding`] entries.
    pub filesystem_bindings: BTreeMap<StorageRootIdentifier, RedbFilesystemBackingBinding>,
}

impl Debug for ConstructRedbStorageAdapterDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstructRedbStorageAdapterDeps")
            .field("filesystem_bindings", &self.filesystem_bindings)
            .finish()
    }
}

/// Fieldless caller-parameter slot for [`super::construct_redb_storage_adapter`] because operational
/// bounds live inside the admitted `HolderScoped` [`RedbStorageDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructRedbStorageAdapterParams {}

/// Payload slot for [`super::construct_redb_storage_adapter`] carrying the holder-narrowed [`RedbStorageDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructRedbStorageAdapterPayload {
    /// Holder-narrowed [`RedbStorageDeclaration`] governing the constructed adapter.
    pub declaration: RedbStorageDeclaration,
}

/// Success return wrapping a constructed [`RedbStorageAdapter`] from [`super::construct_redb_storage_adapter`].
pub struct ConstructRedbStorageAdapterSuccessReturn {
    /// Constructed [`RedbStorageAdapter`] ready for `dyn IStoragePort` dispatch.
    pub adapter: RedbStorageAdapter,
}

impl Debug for ConstructRedbStorageAdapterSuccessReturn {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstructRedbStorageAdapterSuccessReturn")
            .field("adapter", &self.adapter)
            .finish()
    }
}

/// Two-arm return alias for [`super::construct_redb_storage_adapter`].
pub type ConstructRedbStorageAdapterReturn =
    Result<ConstructRedbStorageAdapterSuccessReturn, RedbStorageError>;

/// Standalone four-slot factory function signature implemented by [`super::construct_redb_storage_adapter`].
pub type ConstructRedbStorageAdapterFn = fn(
    &ConstructRedbStorageAdapterDeps,
    ConstructRedbStorageAdapterParams,
    ConstructRedbStorageAdapterPayload,
) -> ConstructRedbStorageAdapterReturn;
