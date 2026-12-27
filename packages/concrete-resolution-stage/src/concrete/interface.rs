//! Public collaborator bundles, runtime configuration records, constructor parameters, and [`HedgedResolutionStage`] for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use cas_port::call::{CasCallDeps, CasCallParams};
use cas_port::reconcile::{CasReconcileDeps, CasReconcileParams, CasReconcilePayload};
use chain_forms_port::call::{ChainFormsCallDeps, ChainFormsCallParams};
use chain_port::quorum_view::{ReadQuorumViewDeps, ReadQuorumViewParams};
use clock_port::call::{CallClockDeps, CallClockParams};
use consumption_stage_port::call::{ConsumptionStageCallDeps, ConsumptionStageCallParams};
use custody_port::call::{CustodyCallDeps, CustodyCallParams};
use custody_port::reconcile::{
    CustodyReconcileDeps, CustodyReconcileParams, CustodyReconcilePayload,
};
use discovery_port::call::{DiscoveryCallDeps, DiscoveryCallParams};
use hashing_port::call::{HashingCallDeps, HashingCallParams};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use ingest_port::call::{IngestCallDeps, IngestCallParams};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest, PrincipalId};
use protocol_products::key_commitment::TlsProfileDescriptor;
use protocol_products::merkle_commitment::CtMerkle512Root;
use resolution_stage_port::declaration::ResolutionStageMemberDeclaration;
use seed_host_port::call::{SeedHostCallDeps, SeedHostCallParams};
use seed_host_port::reconcile::{
    SeedHostReconcileDeps, SeedHostReconcileParams, SeedHostReconcilePayload,
};
use storage_port::call::{StorageCallDeps, StorageCallParams};
use submission_port::call::SubmissionCallParams;
use submission_port::declaration::SubmissionIdentifier;
use submission_port::reconcile::{
    SharedSubmissionPort, SubmissionReconcileDeps, SubmissionReconcileParams,
    SubmissionReconcilePayload,
};
use transport_port::call::{TransportCallDeps, TransportCallParams};

use crate::error::HedgedResolutionError;
use crate::settings::Settings;

/// Owned `'static` collaborator map for borrowed-handle submission dispatch (`Send + Sync + 'static`).
pub type OwnedSubmissionMemberMap = BTreeMap<SubmissionIdentifier, SharedSubmissionPort>;

/// Mode-isolated `SI-20`-admitted local/ingest collaborator bundle (`!Clone`, `!Copy`, secret-free `Debug`, `Send + Sync + 'static`).
pub struct HedgedResolutionLocalDeps {
    /// Local plaintext CAS family call dependencies.
    pub cas: CasCallDeps,
    /// Upstream package ingest family call dependencies.
    pub ingest: IngestCallDeps,
    /// Pure in-process `CT-MERKLE-512-4K-V1` hashing family call dependencies.
    pub hashing: HashingCallDeps,
    /// Local embedded storage family call dependencies.
    pub storage: StorageCallDeps,
    /// Holder-scoped clock family call dependencies.
    pub clock: CallClockDeps,
}

impl Debug for HedgedResolutionLocalDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HedgedResolutionLocalDeps")
            .field("cas", &self.cas)
            .field("ingest", &self.ingest)
            .field("hashing", &self.hashing)
            .field("storage", &self.storage)
            .field("clock", &self.clock)
            .finish()
    }
}

/// `DefaultHedged`-only remote inner-port call tables and optional lapsed-lease inner reconcilers (`!Clone`, `!Copy`, secret-free `Debug`, `Send + Sync + 'static`).
pub struct HedgedResolutionRemoteDeps {
    /// Durable idempotency-store family call dependencies.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Pure in-process chain-forms family call dependencies.
    pub chain_forms: ChainFormsCallDeps,
    /// `2`-of-`3` ledger quorum-view dependencies.
    pub quorum_view: ReadQuorumViewDeps,
    /// Authenticated decryption consumption-stage family call dependencies.
    pub consumption_stage: ConsumptionStageCallDeps,
    /// Swarm ciphertext/sidecar transport family call dependencies.
    pub transport: TransportCallDeps,
    /// Multi-source non-authoritative swarm discovery family call dependencies.
    pub discovery: DiscoveryCallDeps,
    /// Swarm ciphertext/sidecar seed-host family call dependencies.
    pub seed_host: SeedHostCallDeps,
    /// Local credential/key custody family call dependencies.
    pub custody: CustodyCallDeps,
    /// Owned submission member map used to materialize stack-borrowed `SubmissionCallDeps<'_>` per call.
    pub submission_members: OwnedSubmissionMemberMap,
    /// Optional `ResumeByKey` CAS lapsed-lease reconciler dependencies.
    pub cas_reconcile: Option<CasReconcileDeps>,
    /// Optional `ResumeByKey` seed-host lapsed-lease reconciler dependencies.
    pub seed_host_reconcile: Option<SeedHostReconcileDeps>,
    /// Optional `ResumeByKey` custody lapsed-lease reconciler dependencies.
    pub custody_reconcile: Option<CustodyReconcileDeps>,
    /// Optional `ResumeByKey` submission lapsed-lease reconciler dependencies.
    pub submission_reconcile: Option<SubmissionReconcileDeps>,
}

impl Debug for HedgedResolutionRemoteDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let submission_keys: Vec<&'static str> =
            self.submission_members.keys().map(|id| id.name()).collect();
        f.debug_struct("HedgedResolutionRemoteDeps")
            .field("idempotency_store", &self.idempotency_store)
            .field("chain_forms", &self.chain_forms)
            .field("quorum_view", &self.quorum_view)
            .field("consumption_stage", &self.consumption_stage)
            .field("transport", &self.transport)
            .field("discovery", &self.discovery)
            .field("seed_host", &self.seed_host)
            .field("custody", &self.custody)
            .field("submission_members", &submission_keys)
            .field("has_cas_reconcile", &self.cas_reconcile.is_some())
            .field(
                "has_seed_host_reconcile",
                &self.seed_host_reconcile.is_some(),
            )
            .field("has_custody_reconcile", &self.custody_reconcile.is_some())
            .field(
                "has_submission_reconcile",
                &self.submission_reconcile.is_some(),
            )
            .finish()
    }
}

/// Mode-isolated post-fold collaborator bundle enforcing `SI-20` remote absence in `CacheOnly` (`!Clone`, `!Copy`, secret-free `Debug`, `Send + Sync + 'static`).
pub struct HedgedResolutionDeps {
    /// `SI-20`-admitted local/ingest collaborator handles.
    pub local: HedgedResolutionLocalDeps,
    /// `DefaultHedged`-only remote collaborator handles (`None` mandatory in `CacheOnly`; `Some(_)` mandatory in `DefaultHedged`).
    pub remote: Option<HedgedResolutionRemoteDeps>,
}

impl Debug for HedgedResolutionDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HedgedResolutionDeps")
            .field("local", &self.local)
            .field("remote", &self.remote)
            .finish()
    }
}

/// Post-fold local inner-port call configurations wired into [`crate::hedged_resolver`] and [`crate::grant_and_prefetch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HedgedResolutionLocalRuntimeConfig {
    /// Call parameters for `cas-port` `ServeHit`.
    pub cas_serve_params: CasCallParams,
    /// Call parameters for `cas-port` `CommitArtifact`.
    pub cas_commit_params: CasCallParams,
    /// Call parameters for `cas-port` `InspectCachePolicy`.
    pub cas_inspect_params: CasCallParams,
    /// Call parameters for `ingest-port` `FetchUpstreamTarball`.
    pub ingest_fetch_params: IngestCallParams,
    /// Call parameters for `ingest-port` active readiness probe.
    pub ingest_probe_params: IngestCallParams,
    /// Call parameters for `hashing-port` `CommitMerkle`.
    pub hashing_commit_params: HashingCallParams,
    /// Call parameters for `storage-port` read-only snapshot transactions.
    pub storage_read_params: StorageCallParams,
    /// Call parameters for `storage-port` atomic write transactions.
    pub storage_write_params: StorageCallParams,
    /// Call parameters for `clock-port` `read_clock`.
    pub clock_read_params: CallClockParams,
    /// Call parameters for `clock-port` `wait_clock_retry`.
    pub clock_wait_params: CallClockParams,
}

/// Optional `ResumeByKey` inner-port reconciliation templates paired with [`HedgedResolutionRemoteDeps`] reconcilers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HedgedResolutionInnerReconcileConfig {
    /// Optional `cas-port/reconcile` call template invoked during `PrefetchSetMatch` resumption.
    pub cas_reconcile: Option<(CasReconcileParams, CasReconcilePayload)>,
    /// Optional `seed-host-port/reconcile` call template invoked during `PrefetchSetMatch` resumption.
    pub seed_host_reconcile: Option<(SeedHostReconcileParams, SeedHostReconcilePayload)>,
    /// Optional `custody-port/reconcile` call template invoked during `EnqueueGrantRequestBatch` resumption.
    pub custody_reconcile: Option<(CustodyReconcileParams, CustodyReconcilePayload)>,
    /// Optional `submission-port/reconcile` call template invoked during `EnqueueGrantRequestBatch` resumption.
    pub submission_reconcile: Option<(SubmissionReconcileParams, SubmissionReconcilePayload)>,
}

/// Post-fold `DefaultHedged`-only inner-port call configurations and `ResumeByKey` custody templates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HedgedResolutionRemoteRuntimeConfig {
    /// Enclosing `IdempotencyScopeKind::SagaRun` key for `ResumeByKey` store custody.
    pub run_key: StageIdempotencyKey,
    /// Holder-scoped `idempotency-store-port` call parameters admitting `StageLeasesAndOutcomes` plus `AcquireStageLease`, `ResumeStageByKey`, and `SettleStageOutcome`.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Call parameters for `chain-forms-port` `ExtractSignedIntentTranscript`.
    pub chain_forms_params: ChainFormsCallParams,
    /// Call parameters for `chain-port/quorum_view` `read_quorum_view`.
    pub chain_quorum_params: ReadQuorumViewParams,
    /// Call parameters for `consumption-stage-port` `AuthorizeAttempt`.
    pub consumption_authorize_params: ConsumptionStageCallParams,
    /// Call parameters for `consumption-stage-port` `UnwrapCredentialAndDecryptGroup`.
    pub consumption_decrypt_params: ConsumptionStageCallParams,
    /// Call parameters for `discovery-port` `call_discovery`.
    pub discovery_params: DiscoveryCallParams,
    /// Call parameters for `transport-port` `AcquireVerifiedPieces`.
    pub transport_acquire_params: TransportCallParams,
    /// Call parameters for `seed-host-port` `PinCustody`.
    pub seed_host_pin_params: SeedHostCallParams,
    /// Call parameters for `seed-host-port` `InspectArchive`.
    pub seed_host_inspect_params: SeedHostCallParams,
    /// Call parameters for `custody-port` `ReadCustodiedMaterial`.
    pub custody_read_params: CustodyCallParams,
    /// Call parameters for `submission-port` `SubmitIntent`.
    pub submission_params: SubmissionCallParams,
    /// `XA-11` `0-RTT`-rejecting TLS 1.3 profile descriptor for sponsored submission calls.
    pub submission_tls_profile: TlsProfileDescriptor,
    /// Requester principal emitted on `ResumeByKey` `EnqueuedGrantRequestBatch` completion.
    pub resume_requester_principal: PrincipalId,
    /// Deployment identifier emitted on `ResumeByKey` `PrefetchedSetMatch` completion.
    pub resume_deployment_id: DeploymentId,
    /// Held parameter-set digest emitted on `ResumeByKey` `PrefetchedSetMatch` completion.
    pub resume_parameter_set_digest: ParameterSetDigest,
    /// Universal plaintext asset root emitted on `ResumeByKey` completion.
    pub resume_asset_root: CtMerkle512Root,
    /// Optional `ResumeByKey` inner-port reconciliation templates.
    pub inner_reconcile: HedgedResolutionInnerReconcileConfig,
}

/// Mode-isolated post-fold inner-port runtime configuration enforcing `SI-20` remote absence in `CacheOnly`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HedgedResolutionRuntimeConfig {
    /// Local inner-port call configurations.
    pub local: HedgedResolutionLocalRuntimeConfig,
    /// `DefaultHedged`-only inner-port call configurations (`None` mandatory in `CacheOnly`; `Some(_)` mandatory in `DefaultHedged`).
    pub remote: Option<HedgedResolutionRemoteRuntimeConfig>,
}

/// Move-only constructor parameters for [`HedgedResolutionStage::try_new`] (`!Clone`, `!Copy`, secret-free `Debug`, `Send + Sync + 'static`).
pub struct HedgedResolutionConstructorParams {
    /// Validated concrete stage settings.
    pub settings: Settings,
    /// Fold-admitted inner-port runtime call and reconciliation configurations.
    pub runtime_config: HedgedResolutionRuntimeConfig,
    /// Mode-isolated collaborator dependency tables.
    pub deps: HedgedResolutionDeps,
}

impl Debug for HedgedResolutionConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HedgedResolutionConstructorParams")
            .field("settings", &self.settings)
            .field("runtime_config", &self.runtime_config)
            .field("deps", &self.deps)
            .finish()
    }
}

/// Direct two-arm return alias for [`HedgedResolutionStage::try_new`].
pub type HedgedResolutionConstructReturn = Result<HedgedResolutionStage, HedgedResolutionError>;

/// `'static` `Send + Sync` concrete implementing `IResolutionStagePort` for `ResolutionStageIdentifier::HedgedResolution` across all `5` `ResolutionStageOperationKind`s (`PR-03`, `PR-06`–`PR-12`, `LC-12`, `SI-13`, `SI-20`, `XA-03@v3`, `XA-04`).
pub struct HedgedResolutionStage {
    pub(super) settings: Settings,
    pub(super) declaration: ResolutionStageMemberDeclaration,
    pub(super) runtime_config: HedgedResolutionRuntimeConfig,
    pub(super) deps: HedgedResolutionDeps,
}

impl HedgedResolutionStage {
    /// Returns the validated concrete [`Settings`] sealed at construction.
    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Returns the canonical static [`ResolutionStageMemberDeclaration`] verified at construction.
    #[must_use]
    pub const fn declaration(&self) -> &ResolutionStageMemberDeclaration {
        &self.declaration
    }

    /// Returns the post-fold [`HedgedResolutionRuntimeConfig`] sealed at construction.
    #[must_use]
    pub const fn runtime_config(&self) -> &HedgedResolutionRuntimeConfig {
        &self.runtime_config
    }
}

impl Debug for HedgedResolutionStage {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("HedgedResolutionStage")
            .field("settings", &self.settings)
            .field("declaration", &self.declaration)
            .field("runtime_config", &self.runtime_config)
            .field("deps", &self.deps)
            .finish()
    }
}
