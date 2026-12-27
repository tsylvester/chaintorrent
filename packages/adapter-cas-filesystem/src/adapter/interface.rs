//! Public constants, collaborator bundle, constructor parameters, [`FilesystemCasAdapter`], and private synchronous accounting state for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use cas_port::declaration::{CasMemberDeclaration, CasProjectPinId};
use cas_port::port::{CasCommitVisibility, CasEvictionWarningRecord, CasOutput};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemIdentifier, StagingTempKeyDescriptor,
};
use filesystem_port::port::IFilesystemPort;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
use protocol_products::merkle_commitment::CtMerkle512Root;
use storage_port::call::StorageCallDeps;
use storage_port::declaration::StorageIdentifier;
use tokio::sync::Semaphore;

use crate::error::FilesystemCasError;
use crate::settings::FilesystemCasSettings;

/// Canonical direct `tracing` target for [`super`] spans and structured outcome events (`RO-04`, `RO-05@v2`).
pub const FILESYSTEM_CAS_TRACING_TARGET: &str = "adapter_cas_filesystem::adapter";

/// Canonical direct `tracing` span name wrapping every `ICasPort::invoke` call (`RO-04`, `RO-05@v2`).
pub const FILESYSTEM_CAS_SPAN_INVOKE: &str = "cas.filesystem.invoke";

/// Canonical direct `tracing` span name wrapping every inner family-port call (`RO-04`, `RO-05@v2`).
pub const FILESYSTEM_CAS_SPAN_INNER_CALL: &str = "cas.filesystem.inner_call";

/// Fixed `256`-bit `SecretFormDescriptor::DerivedKeyMaterial` key width (`32`) for `CasInput::input_fingerprint` (`XA-03@v3`).
pub const FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES: usize = 32;

/// Non-empty `56`-byte domain-separation context for `CasInput::input_fingerprint` (`XA-03@v3`).
pub const FILESYSTEM_CAS_FINGERPRINT_CONTEXT: &[u8] =
    b"chaintorrent.adapter-cas-filesystem.stage-fingerprint.v1";

/// Canonical holder-scoped `IdempotencyNamespace` isolating `adapter-cas-filesystem` stage custody (`XA-03@v3`).
pub const FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE: &str = "adapter.cas.filesystem";

/// Default stage-lease duration in milliseconds (`30_000`) within [`idempotency_store_port::declaration`] bounds (`XA-03@v3`).
pub const FILESYSTEM_CAS_DEFAULT_LEASE_DURATION_MILLIS: u64 = 30_000;

/// Default stage-outcome retention duration in milliseconds (`86_400_000`) within [`idempotency_store_port::declaration`] bounds (`XA-03@v3`).
pub const FILESYSTEM_CAS_DEFAULT_RETENTION_DURATION_MILLIS: u64 = 86_400_000;

/// Direct two-arm construction return alias for [`FilesystemCasAdapter::try_new`].
pub type FilesystemCasAdapterTryNewReturn = Result<FilesystemCasAdapter, FilesystemCasError>;

/// Injected inner family-port collaborators consumed exclusively through their family `call` entrypoints (`Send + Sync + 'static`, metadata-only `Debug`, zero production `Default`).
#[derive(Clone)]
pub struct FilesystemCasAdapterDeps {
    /// Selected `filesystem-port` member identifier bound per-call into `CallFilesystemDeps`.
    pub filesystem_identifier: FilesystemIdentifier,
    /// Pre-fold `filesystem-port` declaration confined strictly to `FilesystemHolderScope::PlaintextCasStore`.
    pub filesystem_declaration: FilesystemDeclaration,
    /// Shared dynamically dispatchable `IFilesystemPort` handle invoked via `call_filesystem`.
    pub filesystem_port: Arc<dyn IFilesystemPort>,
    /// Wired `idempotency-store-port` collaborator map invoked via `call_idempotency_store`.
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
    /// Selected `idempotency-store-port` member identifier.
    pub idempotency_store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority `idempotency-store-port` plan parameters.
    pub idempotency_store_plan_params: IdempotencyStorePlanParams,
    /// Wired `hashing-port` collaborator map invoked via `call_hashing`.
    pub hashing_deps: HashingCallDeps,
    /// Selected `hashing-port` member identifier (`HashingIdentifier::CtMerkle`).
    pub hashing_identifier: HashingIdentifier,
    /// Wired `storage-port` collaborator map invoked via `call_storage`.
    pub storage_deps: StorageCallDeps,
    /// Selected `storage-port` member identifier.
    pub storage_identifier: StorageIdentifier,
}

impl Debug for FilesystemCasAdapterDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemCasAdapterDeps")
            .field("filesystem_identifier", &self.filesystem_identifier)
            .field("filesystem_declaration", &self.filesystem_declaration)
            .field("filesystem_port", &"<dyn IFilesystemPort>")
            .field(
                "idempotency_store_identifier",
                &self.idempotency_store_identifier,
            )
            .field(
                "idempotency_store_plan_params",
                &self.idempotency_store_plan_params,
            )
            .field("hashing_identifier", &self.hashing_identifier)
            .field("storage_identifier", &self.storage_identifier)
            .finish()
    }
}

/// Move-only constructor parameters for [`FilesystemCasAdapter::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`).
pub struct FilesystemCasAdapterConstructorParams {
    /// Validated pre-fold holder-scoped plaintext CAS settings from [`crate::settings`].
    pub settings: FilesystemCasSettings,
    /// Non-zero `32`-byte `DerivedKeyMaterial` [`SecretWrapper`] for `CasInput::input_fingerprint`.
    pub fingerprint_key: SecretWrapper,
    /// Injected inner family-port collaborators.
    pub deps: FilesystemCasAdapterDeps,
}

impl Debug for FilesystemCasAdapterConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemCasAdapterConstructorParams")
            .field("settings", &self.settings)
            .field(
                "fingerprint_key_form",
                &self.fingerprint_key.form_descriptor(),
            )
            .field("deps", &self.deps)
            .finish()
    }
}

/// Ephemeral per-artifact metadata synchronized strictly synchronously (never held across `.await`).
#[derive(Clone, Debug)]
pub(super) struct TrackedArtifactRecord {
    pub(super) verified_root: CtMerkle512Root,
    pub(super) tarball_byte_length: u64,
    pub(super) visibility: CasCommitVisibility,
    pub(super) requires_non_reauthorizable_warning: bool,
    pub(super) resolving_projects: BTreeSet<CasProjectPinId>,
    pub(super) historical_projects: BTreeSet<CasProjectPinId>,
    pub(super) last_used_sequence: u64,
    pub(super) provisional_staging_key: Option<StagingTempKeyDescriptor>,
    pub(super) slice_boundaries: Vec<(u64, usize)>,
}

/// Ephemeral per-stage-key settled fencing tracker supporting monotonic `recovery_fencing_token` upgrades (`XA-03@v3`).
#[derive(Clone, Debug)]
pub(super) struct SettledStageFencingEntry {
    pub(super) active_fencing_token: FencingToken,
    pub(super) settled_output: CasOutput,
}

/// Strictly synchronous in-memory accounting state for [`FilesystemCasAdapter`].
#[derive(Debug, Default)]
pub(super) struct AdapterAccountingState {
    pub(super) artifacts: BTreeMap<CtMerkle512Root, TrackedArtifactRecord>,
    pub(super) lru_clock: u64,
    pub(super) evicted_artifact_count: u64,
    pub(super) evicted_plaintext_bytes: u64,
    pub(super) hit_count: u64,
    pub(super) miss_count: u64,
    pub(super) cross_project_reuse_count: u64,
    pub(super) eviction_warnings: Vec<CasEvictionWarningRecord>,
    pub(super) settled_fencing: BTreeMap<ExecutionStageIdempotencyKey, SettledStageFencingEntry>,
}

/// `Send`-future `ICasPort` adapter over injected `filesystem-port`, `idempotency-store-port`, `hashing-port`, and `storage-port` collaborators (`PR-04`, `PR-05`, `PR-06`, `XA-03@v3`, `XA-04`, `RO-04`, `RO-05@v2`).
pub struct FilesystemCasAdapter {
    pub(super) settings: FilesystemCasSettings,
    pub(super) declaration: CasMemberDeclaration,
    pub(super) fingerprint_key: SecretWrapper,
    pub(super) deps: FilesystemCasAdapterDeps,
    pub(super) staging_semaphore: Semaphore,
    pub(super) accounting: Mutex<AdapterAccountingState>,
}

impl Debug for FilesystemCasAdapter {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemCasAdapter")
            .field(
                "member_identifier",
                &crate::declaration::FILESYSTEM_CAS_IDENTIFIER,
            )
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field(
                "fingerprint_key_form",
                &self.fingerprint_key.form_descriptor(),
            )
            .field("deps", &self.deps)
            .finish()
    }
}
