//! Internal (`pub(crate)`) collaborator bundles, inner-port call configurations, per-source outcomes, and signature types for [`super`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;

use cas_port::call::{CasCallDeps, CasCallParams};
use chain_port::quorum_view::{ReadQuorumViewDeps, ReadQuorumViewParams};
use clock_port::call::{CallClockDeps, CallClockParams};
use consumption_stage_port::call::{ConsumptionStageCallDeps, ConsumptionStageCallParams};
use custody_port::call::{CustodyCallDeps, CustodyCallParams};
use discovery_port::call::{DiscoveryCallDeps, DiscoveryCallParams};
use hashing_port::call::{HashingCallDeps, HashingCallParams};
use ingest_port::call::{IngestCallDeps, IngestCallParams};
use protocol_products::deployment_identity::DeploymentId;
use resolution_stage_port::declaration::{
    ResolutionStageExecutionContext, ResolutionStagePlanParameters, ResolvePackageInput,
    ResolvedPackageOutput, SynthesizeOutagePackumentInput, SynthesizedOutagePackumentOutput,
};
use resolution_stage_port::error::CiphertextSourceStage;
use storage_port::call::{StorageCallDeps, StorageCallParams};
use transport_port::call::{TransportCallDeps, TransportCallParams};

use crate::error::HedgedResolutionError;
use crate::settings::Settings;

/// Mode-isolated `SI-20` local and upstream-ingest collaborator bundle with zero compile-time access to chain, swarm, custody, or decryption-stage ports.
#[derive(Clone, Copy)]
pub(crate) struct CacheOnlyResolverDeps<'a> {
    /// Local plaintext CAS family call dependencies.
    pub cas_deps: &'a CasCallDeps,
    /// Upstream package ingest family call dependencies.
    pub ingest_deps: &'a IngestCallDeps,
    /// Pure in-process `CT-MERKLE-512-4K-V1` hashing family call dependencies.
    pub hashing_deps: &'a HashingCallDeps,
    /// Local embedded storage family call dependencies.
    pub storage_deps: &'a StorageCallDeps,
    /// Holder-scoped clock family call dependencies.
    pub clock_deps: &'a CallClockDeps,
}

impl Debug for CacheOnlyResolverDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheOnlyResolverDeps")
            .field("cas_deps", self.cas_deps)
            .field("ingest_deps", self.ingest_deps)
            .field("hashing_deps", self.hashing_deps)
            .field("storage_deps", self.storage_deps)
            .field("clock_deps", self.clock_deps)
            .finish()
    }
}

/// `DefaultHedged`-only remote, chain-quorum, swarm, custody, and authenticated decryption collaborator bundle.
#[derive(Clone, Copy)]
pub(crate) struct HedgedResolverRemoteDeps<'a> {
    /// Authenticated decryption consumption-stage family call dependencies.
    pub consumption_stage_deps: &'a ConsumptionStageCallDeps,
    /// `2`-of-`3` ledger quorum-view dependencies.
    pub quorum_view_deps: &'a ReadQuorumViewDeps,
    /// Swarm ciphertext/sidecar transport family call dependencies.
    pub transport_deps: &'a TransportCallDeps,
    /// Multi-source non-authoritative swarm discovery family call dependencies.
    pub discovery_deps: &'a DiscoveryCallDeps,
    /// Local credential/key custody family call dependencies.
    pub custody_deps: &'a CustodyCallDeps,
}

impl Debug for HedgedResolverRemoteDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HedgedResolverRemoteDeps")
            .field("consumption_stage_deps", self.consumption_stage_deps)
            .field("quorum_view_deps", self.quorum_view_deps)
            .field("transport_deps", self.transport_deps)
            .field("discovery_deps", self.discovery_deps)
            .field("custody_deps", self.custody_deps)
            .finish()
    }
}

/// Combined collaborator dependency bundle for [`super::resolve_package`] and [`super::synthesize_outage_packument`].
#[derive(Clone, Copy)]
pub(crate) struct HedgedResolverDeps<'a> {
    /// `SI-20`-admitted local/ingest collaborator handles.
    pub local_deps: CacheOnlyResolverDeps<'a>,
    /// Optional `DefaultHedged`-only remote collaborator handles (`None` permitted and never read in `CacheOnly`).
    pub remote_deps: Option<HedgedResolverRemoteDeps<'a>>,
}

impl Debug for HedgedResolverDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HedgedResolverDeps")
            .field("local_deps", &self.local_deps)
            .field("remote_deps", &self.remote_deps)
            .finish()
    }
}

/// Fold-admitted inner-port call configurations for local CAS, ingest, hashing, storage, and clock invocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalResolutionCallConfig {
    /// Call parameters for `cas-port` `ServeHit`.
    pub cas_serve_params: CasCallParams,
    /// Call parameters for `cas-port` `CommitArtifact`.
    pub cas_commit_params: CasCallParams,
    /// Call parameters for `ingest-port` `FetchUpstreamTarball`.
    pub ingest_fetch_params: IngestCallParams,
    /// Call parameters for `hashing-port` `CommitMerkle`.
    pub hashing_commit_params: HashingCallParams,
    /// Call parameters for `storage-port` dead-root tracking transactions.
    pub storage_dead_root_params: StorageCallParams,
    /// Call parameters for `clock-port` `read_clock`.
    pub clock_read_params: CallClockParams,
    /// Call parameters for `clock-port` `wait_clock_retry`.
    pub clock_wait_params: CallClockParams,
}

/// Fold-admitted inner-port call configurations for `DefaultHedged` quorum, discovery, transport, custody, and consumption-stage invocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoteResolutionCallConfig {
    /// Call parameters for `chain-port/quorum_view` `read_quorum_view`.
    pub chain_quorum_params: ReadQuorumViewParams,
    /// Call parameters for `discovery-port` `call_discovery`.
    pub discovery_params: DiscoveryCallParams,
    /// Call parameters for `transport-port` `AcquireVerifiedPieces`.
    pub transport_acquire_params: TransportCallParams,
    /// Call parameters for `custody-port` `ReadCustodiedMaterial`.
    pub custody_read_params: CustodyCallParams,
    /// Call parameters for `consumption-stage-port` `AuthorizeAttempt`.
    pub consumption_authorize_params: ConsumptionStageCallParams,
    /// Call parameters for `consumption-stage-port` `UnwrapCredentialAndDecryptGroup`.
    pub consumption_decrypt_params: ConsumptionStageCallParams,
}

/// Closed internal per-source attempt outcome coordinating hedged stage polling, dead-root marking, and bounded grant-wait entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SourceAttemptOutcome {
    /// Source delivered verified `CT-MERKLE-512-4K-V1` plaintext output.
    VerifiedPlaintext(ResolvedPackageOutput),
    /// Decrypted deployment plaintext disagreed with target `asset_root` and was marked dead.
    DeadDeploymentRootObserved {
        /// Deployment identifier marked `DEPLOYMENT_DEAD`.
        deployment_id: DeploymentId,
    },
    /// Asset was not held locally or lacked a held credential.
    NotHeldOrAbsent {
        /// Whether the asset is known on the ledger without a held credential (`true`) or absent (`false`).
        asset_known_on_ledger: bool,
    },
    /// Source was temporarily unavailable or timed out within its budget.
    UnavailableOrTimedOut,
    /// Ciphertext stage was refused authenticated decryption authorization by `consumption-stage-port`.
    AuthorizationRefused {
        /// Narrowed ciphertext source stage whose authorization was refused.
        source_stage: CiphertextSourceStage,
    },
}

/// Parameters for [`super::resolve_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvePackageParams<'a> {
    /// Validated concrete stage settings.
    pub settings: &'a Settings,
    /// Validated resolution-stage plan parameters.
    pub plan_parameters: &'a ResolutionStagePlanParameters,
    /// Fold-admitted local inner-port call configurations.
    pub local_config: LocalResolutionCallConfig,
    /// Optional fold-admitted remote inner-port call configurations (`Some` required in `DefaultHedged`).
    pub remote_config: Option<RemoteResolutionCallConfig>,
}

/// Per-run payload for [`super::resolve_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvePackagePayload {
    /// Validated execution context carrying `ExecutionStageIdempotencyKey` and `InputFingerprint`.
    pub execution_context: ResolutionStageExecutionContext,
    /// Fresh `ResolvePackage` input.
    pub input: ResolvePackageInput,
}

/// Direct two-arm return alias for [`super::resolve_package`].
pub(crate) type ResolvePackageReturn = Result<ResolvedPackageOutput, HedgedResolutionError>;

/// Heap-allocated `Send` future returned by [`super::resolve_package`].
pub(crate) type ResolvePackageFuture<'a> =
    Pin<Box<dyn Future<Output = ResolvePackageReturn> + Send + 'a>>;

/// Function-pointer signature alias implemented by [`super::resolve_package`].
#[cfg(test)]
pub(crate) type ResolvePackageFn = for<'a> fn(
    &'a HedgedResolverDeps<'a>,
    ResolvePackageParams<'a>,
    ResolvePackagePayload,
) -> ResolvePackageFuture<'a>;

/// Parameters for [`super::synthesize_outage_packument`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SynthesizeOutagePackumentParams<'a> {
    /// Validated concrete stage settings.
    pub settings: &'a Settings,
    /// Validated resolution-stage plan parameters.
    pub plan_parameters: &'a ResolutionStagePlanParameters,
    /// Fold-admitted local inner-port call configurations.
    pub local_config: LocalResolutionCallConfig,
    /// Optional fold-admitted remote inner-port call configurations (`Some` required in `DefaultHedged`).
    pub remote_config: Option<RemoteResolutionCallConfig>,
}

/// Per-run payload for [`super::synthesize_outage_packument`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SynthesizeOutagePackumentPayload {
    /// Validated execution context carrying `ExecutionStageIdempotencyKey` and `InputFingerprint`.
    pub execution_context: ResolutionStageExecutionContext,
    /// Fresh `SynthesizeOutagePackument` input.
    pub input: SynthesizeOutagePackumentInput,
}

/// Direct two-arm return alias for [`super::synthesize_outage_packument`].
pub(crate) type SynthesizeOutagePackumentReturn =
    Result<SynthesizedOutagePackumentOutput, HedgedResolutionError>;

/// Heap-allocated `Send` future returned by [`super::synthesize_outage_packument`].
pub(crate) type SynthesizeOutagePackumentFuture<'a> =
    Pin<Box<dyn Future<Output = SynthesizeOutagePackumentReturn> + Send + 'a>>;

/// Function-pointer signature alias implemented by [`super::synthesize_outage_packument`].
#[cfg(test)]
pub(crate) type SynthesizeOutagePackumentFn = for<'a> fn(
    &'a HedgedResolverDeps<'a>,
    SynthesizeOutagePackumentParams<'a>,
    SynthesizeOutagePackumentPayload,
) -> SynthesizeOutagePackumentFuture<'a>;
