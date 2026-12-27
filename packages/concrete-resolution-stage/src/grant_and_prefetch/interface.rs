//! Internal (`pub(crate)`) collaborator bundles, inner-port call configurations, move-only single-use error carrier, and signature types for [`super`].

use std::fmt::{Debug, Display, Formatter};
use std::future::Future;
use std::pin::Pin;

use cas_port::call::{CasCallDeps, CasCallParams};
use chain_forms_port::call::{ChainFormsCallDeps, ChainFormsCallParams};
use chain_port::quorum_view::{ReadQuorumViewDeps, ReadQuorumViewParams};
use clock_port::call::{CallClockDeps, CallClockParams};
use custody_port::call::{CustodyCallDeps, CustodyCallParams};
use discovery_port::call::{DiscoveryCallDeps, DiscoveryCallParams};
use hashing_port::call::{HashingCallDeps, HashingCallParams};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use ingest_port::call::{IngestCallDeps, IngestCallParams};
use protocol_products::key_commitment::TlsProfileDescriptor;
use resolution_stage_port::declaration::{
    EnqueueGrantRequestBatchInput, EnqueuedGrantRequestBatchOutput,
    EvaluateIndependenceHealthInput, EvaluatedIndependenceHealthOutput, PrefetchSetMatchInput,
    PrefetchedSetMatchOutput, ResolutionStageExecutionContext, ResolutionStagePlanParameters,
    ResolutionStageUnconsumedSingleUseInputs,
};
use seed_host_port::call::{SeedHostCallDeps, SeedHostCallParams};
use storage_port::call::{StorageCallDeps, StorageCallParams};
use submission_port::call::{SubmissionCallDeps, SubmissionCallParams};
use transport_port::call::{TransportCallDeps, TransportCallParams};

use crate::error::HedgedResolutionError;
use crate::settings::Settings;

/// Mode-isolated `SI-20` local and ingest collaborator bundle with zero compile-time access to chain, submission, swarm, seed-host, custody, or idempotency-store ports.
#[derive(Clone, Copy)]
pub(crate) struct CacheOnlyHealthDeps<'a> {
    /// Local plaintext CAS family call dependencies.
    pub cas_deps: &'a CasCallDeps,
    /// Upstream package ingest family call dependencies.
    pub ingest_deps: &'a IngestCallDeps,
    /// Local embedded storage family call dependencies.
    pub storage_deps: &'a StorageCallDeps,
    /// Holder-scoped clock family call dependencies.
    pub clock_deps: &'a CallClockDeps,
}

impl Debug for CacheOnlyHealthDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheOnlyHealthDeps")
            .field("cas_deps", self.cas_deps)
            .field("ingest_deps", self.ingest_deps)
            .field("storage_deps", self.storage_deps)
            .field("clock_deps", self.clock_deps)
            .finish()
    }
}

/// `DefaultHedged`-only remote collaborator bundle holding strictly the nine called remote inner-port handles.
#[derive(Clone, Copy)]
pub(crate) struct GrantAndPrefetchRemoteDeps<'a> {
    /// Durable idempotency-store family call dependencies.
    pub idempotency_store_deps: &'a IdempotencyStoreCallDeps,
    /// Pure in-process `CT-MERKLE-512-4K-V1` hashing family call dependencies.
    pub hashing_deps: &'a HashingCallDeps,
    /// Pure in-process chain-forms family call dependencies.
    pub chain_forms_deps: &'a ChainFormsCallDeps,
    /// `2`-of-`3` ledger quorum-view dependencies.
    pub quorum_view_deps: &'a ReadQuorumViewDeps,
    /// Swarm ciphertext/sidecar transport family call dependencies.
    pub transport_deps: &'a TransportCallDeps,
    /// Multi-source non-authoritative swarm discovery family call dependencies.
    pub discovery_deps: &'a DiscoveryCallDeps,
    /// Swarm ciphertext/sidecar seed-host family call dependencies.
    pub seed_host_deps: &'a SeedHostCallDeps,
    /// Local credential/key custody family call dependencies.
    pub custody_deps: &'a CustodyCallDeps,
    /// Sponsored intent submission family call dependencies.
    pub submission_deps: &'a SubmissionCallDeps<'a>,
}

impl Debug for GrantAndPrefetchRemoteDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantAndPrefetchRemoteDeps")
            .field("idempotency_store_deps", self.idempotency_store_deps)
            .field("hashing_deps", self.hashing_deps)
            .field("chain_forms_deps", self.chain_forms_deps)
            .field("quorum_view_deps", self.quorum_view_deps)
            .field("transport_deps", self.transport_deps)
            .field("discovery_deps", self.discovery_deps)
            .field("seed_host_deps", self.seed_host_deps)
            .field("custody_deps", self.custody_deps)
            .field("submission_deps", self.submission_deps)
            .finish()
    }
}

/// Combined collaborator dependency bundle for [`super::enqueue_grant_request_batch`], [`super::prefetch_set_match`], and [`super::evaluate_independence_health`].
#[derive(Clone, Copy)]
pub(crate) struct GrantAndPrefetchDeps<'a> {
    /// `SI-20`-admitted local/ingest collaborator handles.
    pub local_deps: CacheOnlyHealthDeps<'a>,
    /// Optional `DefaultHedged`-only remote collaborator handles (`None` permitted and never read in `CacheOnly`).
    pub remote_deps: Option<GrantAndPrefetchRemoteDeps<'a>>,
}

impl Debug for GrantAndPrefetchDeps<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantAndPrefetchDeps")
            .field("local_deps", &self.local_deps)
            .field("remote_deps", &self.remote_deps)
            .finish()
    }
}

/// Fold-admitted inner-port call configurations for local CAS, ingest, storage, and clock invocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalHealthCallConfig {
    /// Call parameters for `cas-port` `InspectCachePolicy`.
    pub cas_inspect_params: CasCallParams,
    /// Call parameters for `cas-port` `ServeHit`.
    pub cas_serve_params: CasCallParams,
    /// Call parameters for `ingest-port` active readiness probe.
    pub ingest_probe_params: IngestCallParams,
    /// Call parameters for `storage-port` read-only snapshot transactions.
    pub storage_read_params: StorageCallParams,
    /// Call parameters for `storage-port` atomic write transactions.
    pub storage_write_params: StorageCallParams,
    /// Call parameters for `clock-port` `read_clock`.
    pub clock_read_params: CallClockParams,
    /// Call parameters for `clock-port` `wait_clock_retry`.
    pub clock_wait_params: CallClockParams,
}

/// Fold-admitted inner-port call configurations for `DefaultHedged` grant-batch, `SET_MATCH` prefetch, and remote active health-probe invocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemoteGrantAndPrefetchCallConfig {
    /// Call parameters for `idempotency-store-port` lease, settlement, and lapsed-record operations.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Call parameters for `hashing-port` `CommitMerkle`.
    pub hashing_params: HashingCallParams,
    /// Call parameters for `chain-forms-port` `ExtractSignedIntentTranscript`.
    pub chain_forms_params: ChainFormsCallParams,
    /// Call parameters for `chain-port/quorum_view` `read_quorum_view`.
    pub chain_quorum_params: ReadQuorumViewParams,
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
}

/// Move-only single-use-preserving error carrier for [`super::enqueue_grant_request_batch`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct EnqueueGrantRequestBatchError {
    /// Confined concrete member or protocol error.
    pub error: HedgedResolutionError,
    /// Unconsumed move-only single-use inputs recovered intact on pre-effect refusal (empty on post-effect or ambiguous failures).
    pub unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs,
}

impl Debug for EnqueueGrantRequestBatchError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnqueueGrantRequestBatchError")
            .field("error", &self.error)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl Display for EnqueueGrantRequestBatchError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (unconsumed_single_use_inputs: {})",
            self.error, self.unconsumed_single_use_inputs
        )
    }
}

/// Parameters for [`super::enqueue_grant_request_batch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnqueueGrantRequestBatchParams<'a> {
    /// Validated concrete stage settings.
    pub settings: &'a Settings,
    /// Validated resolution-stage plan parameters.
    pub plan_parameters: &'a ResolutionStagePlanParameters,
    /// Fold-admitted local inner-port call configurations.
    pub local_config: LocalHealthCallConfig,
    /// Optional fold-admitted remote inner-port call configurations (`Some` required in `DefaultHedged`).
    pub remote_config: Option<RemoteGrantAndPrefetchCallConfig>,
}

/// Move-only per-run payload for [`super::enqueue_grant_request_batch`] (`!Clone`, `!Copy`).
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) struct EnqueueGrantRequestBatchPayload {
    /// Validated execution context carrying `ExecutionStageIdempotencyKey`, `FencingToken`, and `InputFingerprint`.
    pub execution_context: ResolutionStageExecutionContext,
    /// Move-only `EnqueueGrantRequestBatch` input carrying `SignedIntentProduct`s.
    pub input: EnqueueGrantRequestBatchInput,
}

impl Debug for EnqueueGrantRequestBatchPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnqueueGrantRequestBatchPayload")
            .field("execution_context", &self.execution_context)
            .field("input", &self.input)
            .finish()
    }
}

/// Direct two-arm return alias for [`super::enqueue_grant_request_batch`].
pub(crate) type EnqueueGrantRequestBatchReturn =
    Result<EnqueuedGrantRequestBatchOutput, EnqueueGrantRequestBatchError>;

/// Heap-allocated `Send` future returned by [`super::enqueue_grant_request_batch`].
pub(crate) type EnqueueGrantRequestBatchFuture<'a> =
    Pin<Box<dyn Future<Output = EnqueueGrantRequestBatchReturn> + Send + 'a>>;

/// Function-pointer signature alias implemented by [`super::enqueue_grant_request_batch`].
#[cfg(test)]
pub(crate) type EnqueueGrantRequestBatchFn = for<'a> fn(
    &'a GrantAndPrefetchDeps<'a>,
    EnqueueGrantRequestBatchParams<'a>,
    EnqueueGrantRequestBatchPayload,
) -> EnqueueGrantRequestBatchFuture<'a>;

/// Parameters for [`super::prefetch_set_match`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrefetchSetMatchParams<'a> {
    /// Validated concrete stage settings.
    pub settings: &'a Settings,
    /// Validated resolution-stage plan parameters.
    pub plan_parameters: &'a ResolutionStagePlanParameters,
    /// Fold-admitted local inner-port call configurations.
    pub local_config: LocalHealthCallConfig,
    /// Optional fold-admitted remote inner-port call configurations (`Some` required in `DefaultHedged`).
    pub remote_config: Option<RemoteGrantAndPrefetchCallConfig>,
}

/// Per-run payload for [`super::prefetch_set_match`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrefetchSetMatchPayload {
    /// Validated execution context carrying `ExecutionStageIdempotencyKey`, `FencingToken`, and `InputFingerprint`.
    pub execution_context: ResolutionStageExecutionContext,
    /// `PrefetchSetMatch` input.
    pub input: PrefetchSetMatchInput,
}

/// Direct two-arm return alias for [`super::prefetch_set_match`].
pub(crate) type PrefetchSetMatchReturn = Result<PrefetchedSetMatchOutput, HedgedResolutionError>;

/// Heap-allocated `Send` future returned by [`super::prefetch_set_match`].
pub(crate) type PrefetchSetMatchFuture<'a> =
    Pin<Box<dyn Future<Output = PrefetchSetMatchReturn> + Send + 'a>>;

/// Function-pointer signature alias implemented by [`super::prefetch_set_match`].
#[cfg(test)]
pub(crate) type PrefetchSetMatchFn = for<'a> fn(
    &'a GrantAndPrefetchDeps<'a>,
    PrefetchSetMatchParams<'a>,
    PrefetchSetMatchPayload,
) -> PrefetchSetMatchFuture<'a>;

/// Parameters for [`super::evaluate_independence_health`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EvaluateIndependenceHealthParams<'a> {
    /// Validated concrete stage settings.
    pub settings: &'a Settings,
    /// Validated resolution-stage plan parameters.
    pub plan_parameters: &'a ResolutionStagePlanParameters,
    /// Fold-admitted local inner-port call configurations.
    pub local_config: LocalHealthCallConfig,
    /// Optional fold-admitted remote inner-port call configurations (`Some` required in `DefaultHedged`).
    pub remote_config: Option<RemoteGrantAndPrefetchCallConfig>,
}

/// Per-run payload for [`super::evaluate_independence_health`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EvaluateIndependenceHealthPayload {
    /// Validated execution context carrying `ExecutionStageIdempotencyKey` and `InputFingerprint`.
    pub execution_context: ResolutionStageExecutionContext,
    /// `EvaluateIndependenceHealth` input.
    pub input: EvaluateIndependenceHealthInput,
}

/// Direct two-arm return alias for [`super::evaluate_independence_health`].
pub(crate) type EvaluateIndependenceHealthReturn =
    Result<EvaluatedIndependenceHealthOutput, HedgedResolutionError>;

/// Heap-allocated `Send` future returned by [`super::evaluate_independence_health`].
pub(crate) type EvaluateIndependenceHealthFuture<'a> =
    Pin<Box<dyn Future<Output = EvaluateIndependenceHealthReturn> + Send + 'a>>;

/// Function-pointer signature alias implemented by [`super::evaluate_independence_health`].
#[cfg(test)]
pub(crate) type EvaluateIndependenceHealthFn = for<'a> fn(
    &'a GrantAndPrefetchDeps<'a>,
    EvaluateIndependenceHealthParams<'a>,
    EvaluateIndependenceHealthPayload,
) -> EvaluateIndependenceHealthFuture<'a>;
