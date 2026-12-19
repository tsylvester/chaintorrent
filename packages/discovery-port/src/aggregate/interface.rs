//! Public map, two-arm return, sendable future, and function-pointer aliases alongside standalone four-slot signature structs and outcome record for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::MerkleRoot;

use crate::acceptance::{DiscoveryAcceptedForms, SeederMapChainServiceForms};
use crate::declaration::{
    DiscoveryCandidatePeerSet, DiscoveryDeclaration, DiscoveryIdentifier,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryMemberCandidateBatch,
    DiscoveryStagePlanParams,
};
use crate::error::{DiscoveryError, NonEmptyDiscoverySourceFailures};
use crate::port::{DiscoveryPortCallFuture, IDiscoveryPort};

/// Deterministically ordered static member declaration map keyed by [`DiscoveryIdentifier`] (`SW-02`).
pub type DiscoveryMemberDeclarationMap = BTreeMap<DiscoveryIdentifier, DiscoveryDeclaration>;

/// Deterministically ordered dynamically dispatchable `Send + Sync` discovery port map keyed by [`DiscoveryIdentifier`] (`SW-02`).
pub type DiscoveryMemberPortMap = BTreeMap<DiscoveryIdentifier, Arc<dyn IDiscoveryPort>>;

/// Two-arm return type for [`super::aggregate_discovery`] (`SW-02`).
pub type AggregateDiscoveryReturn = Result<AggregateDiscoverySuccessReturn, DiscoveryError>;

/// Heap-allocated sendable future returned by [`super::aggregate_discovery`], tying lifetime `'a` strictly to `&'a AggregateDiscoveryDeps` while taking `params` and `payload` by value (`SW-02`).
pub type AggregateDiscoveryFuture<'a> =
    Pin<Box<dyn Future<Output = AggregateDiscoveryReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature for [`super::aggregate_discovery`] (`SW-02`).
pub type AggregateDiscoveryFn = for<'a> fn(
    &'a AggregateDiscoveryDeps,
    AggregateDiscoveryParams,
    AggregateDiscoveryPayload,
) -> AggregateDiscoveryFuture<'a>;

/// Private future-owned ordered map of in-flight member futures polled lock-free inside [`super::aggregate_discovery`].
pub(super) type InFlightDiscoveryFutureMap<'a> =
    BTreeMap<DiscoveryIdentifier, DiscoveryPortCallFuture<'a>>;

/// Private arrival-ordered resolution record for one configured discovery source completing without an `AbortStageImmediately` failure.
pub(super) enum ResolvedMemberOutcome {
    /// Member port call returned `Ok(batch)` awaiting pre-decode `MemberBatchReceipt` and per-source `admit_peers` validation.
    Batch {
        /// Configured [`DiscoveryIdentifier`] under which the port was invoked.
        invoked_member: DiscoveryIdentifier,
        /// Candidate peer batch returned by the member port.
        batch: DiscoveryMemberCandidateBatch,
    },
    /// Member port call returned an `IsolateNonAuthoritativeSource` failure (`ValueRefusal` or `PreEffectFailure`).
    PortFailure {
        /// Configured [`DiscoveryIdentifier`] under which the port was invoked.
        invoked_member: DiscoveryIdentifier,
        /// Unaltered non-authoritative [`DiscoveryError`] returned by the member port.
        error: DiscoveryError,
    },
}

/// Private arrival-ordered poll completion payload pairing resolved member outcomes with total `poll_fn` pass count.
pub(super) struct ConcurrentPollCompletion {
    /// Member outcomes in arrival order with same-poll ties broken in ascending [`DiscoveryIdentifier`] order.
    pub(super) resolved_outcomes: Vec<ResolvedMemberOutcome>,
    /// Total `std::future::poll_fn` passes executed before all configured futures resolved.
    pub(super) poll_pass_count: usize,
}

/// Private two-arm return alias for concurrent `std::future::poll_fn` polling inside [`super::aggregate_discovery`].
pub(super) type InternalConcurrentPollReturn = Result<ConcurrentPollCompletion, DiscoveryError>;

/// Private pre-dispatch output carrying validated query, stage-accepted forms, and spawned member futures ready for concurrent polling.
pub(super) struct PreparedConcurrentDispatch<'a> {
    /// Validated fresh multi-homed swarm-locator query.
    pub(super) query: DiscoveryLocatorQuery,
    /// Admitted stage input, per-member, and stage output forms and candidate ceilings.
    pub(super) accepted_forms: DiscoveryAcceptedForms,
    /// Ordered in-flight `IDiscoveryPort::invoke` futures keyed by configured [`DiscoveryIdentifier`].
    pub(super) in_flight: InFlightDiscoveryFutureMap<'a>,
}

/// Private two-arm return alias for synchronous pre-dispatch checks and concurrent future creation inside [`super::aggregate_discovery`].
pub(super) type InternalPreDispatchReturn<'a> =
    Result<PreparedConcurrentDispatch<'a>, DiscoveryError>;

/// Private two-arm unit validation return alias for per-source batch receipt validation inside [`super`].
pub(super) type InternalBatchReceiptReturn = Result<(), DiscoveryError>;

/// Private borrowed stage context passed to per-source `MemberBatchReceipt` and `admit_peers` validation inside [`super`].
pub(super) struct MemberBatchValidationContext<'a> {
    /// Stage declaration map, stage plan, and optional chain-service form summary.
    pub(super) params: &'a AggregateDiscoveryParams,
    /// Pre-decode stage-accepted forms and per-member effective candidate limits.
    pub(super) accepted_forms: &'a DiscoveryAcceptedForms,
    /// Validated locator query driving the discovery call.
    pub(super) query: &'a DiscoveryLocatorQuery,
    /// Invocation stage idempotency key.
    pub(super) idempotency_key: StageIdempotencyKey,
}

/// Injected dynamically dispatchable [`IDiscoveryPort`] collaborators keyed by [`DiscoveryIdentifier`] for [`super::aggregate_discovery`] (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02
/// // Contract: AggregateDiscoveryDeps formats sorted DiscoveryIdentifier::name keys via Debug without requiring a Debug supertrait on dyn IDiscoveryPort.
/// // Arrange: two dyn-compatible IDiscoveryPort implementations inserted under SeederMap and Local inside DiscoveryMemberPortMap.
/// // Act: construct AggregateDiscoveryDeps, clone it, and format it with Debug.
/// // Assert: formatted Debug output lists ["local", "seeder_map"] in canonical ascending DiscoveryIdentifier order.
/// use std::sync::Arc;
/// use discovery_port::aggregate::{AggregateDiscoveryDeps, DiscoveryMemberPortMap};
/// use discovery_port::declaration::{
///     DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInvocationPayload,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail,
///     DiscoveryRefusalDetailErrorParams,
/// };
/// use discovery_port::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};
///
/// struct StubDiscoveryPort {
///     member: DiscoveryIdentifier,
/// }
///
/// impl IDiscoveryPort for StubDiscoveryPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: DiscoveryPortParams,
///         payload: DiscoveryInvocationPayload,
///     ) -> DiscoveryPortCallFuture<'a> {
///         let member = self.member;
///         Box::pin(std::future::ready(Err(DiscoveryError::from_refusal_detail(
///             DiscoveryRefusalDetailErrorParams {
///                 disposition: DiscoveryDisposition::ValueRefusal,
///                 member: Some(member),
///                 detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
///                     idempotency_key: payload.idempotency_key,
///                     effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///                 },
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let seeder_port: Arc<dyn IDiscoveryPort> = Arc::new(StubDiscoveryPort {
///     member: DiscoveryIdentifier::SeederMap,
/// });
/// let local_port: Arc<dyn IDiscoveryPort> = Arc::new(StubDiscoveryPort {
///     member: DiscoveryIdentifier::Local,
/// });
/// let members = DiscoveryMemberPortMap::from([
///     (DiscoveryIdentifier::SeederMap, seeder_port),
///     (DiscoveryIdentifier::Local, local_port),
/// ]);
///
/// // Act
/// let deps = AggregateDiscoveryDeps { members }.clone();
/// let formatted = format!("{deps:?}");
///
/// // Assert
/// assert_eq!(
///     formatted,
///     "AggregateDiscoveryDeps { members: [\"local\", \"seeder_map\"] }"
/// );
/// ```
#[derive(Clone)]
pub struct AggregateDiscoveryDeps {
    /// Ordered map of injected [`IDiscoveryPort`] collaborators holding zero unused handles, zero clocks, and zero locks.
    pub members: DiscoveryMemberPortMap,
}

impl Debug for AggregateDiscoveryDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(DiscoveryIdentifier::name)
            .collect();
        f.debug_struct("AggregateDiscoveryDeps")
            .field("members", &member_names)
            .finish()
    }
}

/// Static member declarations, validated stage plan parameters, and optional pre-fold `seeder_map` chain-service form summary for [`super::aggregate_discovery`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AggregateDiscoveryParams {
    /// Static [`DiscoveryDeclaration`] map verified for exact key-and-identifier bijection with `stage_plan.configured_sources()`.
    pub declarations: DiscoveryMemberDeclarationMap,
    /// Validated stage plan parameters fixing configured sources, admitted peer policy, output codec, candidate ceilings, and `seeder_map` settlement-tier floor.
    pub stage_plan: DiscoveryStagePlanParams,
    /// Optional pre-fold `Deployment.locators` chain-service form summary evaluated when [`DiscoveryIdentifier::SeederMap`] (`BS16`, `BS20`) is configured (`None` during runtime receipt checks without chain-service declarations).
    pub seeder_map_chain_service: Option<SeederMapChainServiceForms>,
}

/// Per-call invocation payload and optional prior stage candidate peer set entering [`super::aggregate_discovery`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateDiscoveryPayload {
    /// Per-call invocation payload carrying `StageIdempotencyKey` and `DiscoveryInvocationEnvelope` (`Fresh(DiscoveryLocatorQuery)` or `ResumeByKey`).
    pub invocation: DiscoveryInvocationPayload,
    /// Optional previously admitted stage [`DiscoveryCandidatePeerSet`] validated ahead of port dispatch and seeding first-arrival deduplication across incremental discovery waves.
    pub existing_peer_set: Option<DiscoveryCandidatePeerSet>,
}

/// Admitted descriptors, stage-admitted deduplicated candidate peer set, authenticated target [`MerkleRoot`], succeeded sources, isolated non-authoritative source failures, and conserved admission counters returned by [`super::aggregate_discovery`] (`SW-02`).
#[derive(Debug, PartialEq, Eq)]
pub struct AggregateDiscoverySuccessReturn {
    /// Admitted input, per-member, and stage output descriptors and effective candidate ceilings computed by `accept_discovery`.
    pub accepted_forms: DiscoveryAcceptedForms,
    /// Validated stage-admitted [`DiscoveryCandidatePeerSet`] carrying `accepted_forms.stage_output_form`, unioned `contributing_sources`, and first-arrival endpoint-deduplicated candidates.
    pub candidate_peer_set: DiscoveryCandidatePeerSet,
    /// Authenticated `64`-byte swarm-object [`MerkleRoot`] receipt-decoded and verified across all locators in `DiscoveryLocatorQuery`.
    pub expected_object_root: MerkleRoot,
    /// Non-empty ordered set of configured [`DiscoveryIdentifier`]s whose port call, pre-decode `MemberBatchReceipt` acceptance, and per-source `admit_peers` validation succeeded.
    pub succeeded_sources: BTreeSet<DiscoveryIdentifier>,
    /// Optional non-empty isolated non-authoritative source failures (`ValueRefusal` or `PreEffectFailure`) recorded when at least one sibling configured source succeeded.
    pub isolated_source_failures: Option<NonEmptyDiscoverySourceFailures>,
    /// Count of distinct newly admitted `CandidatePeerProduct`s appended across all succeeded batches.
    pub newly_admitted_count: usize,
    /// Count of valid duplicate candidate observations suppressed by first-arrival deduplication across all succeeded batches.
    pub duplicate_count: usize,
    /// Count of valid unique candidate observations omitted after reaching `max_aggregated_candidates` across all succeeded batches.
    pub capacity_dropped_count: usize,
}
