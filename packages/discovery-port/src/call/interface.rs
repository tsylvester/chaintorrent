//! Public outcome, sendable future, and function-pointer aliases alongside closed selection scope, four-slot signature structs, and direct boundary output object for [`super`].

use std::collections::BTreeSet;
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::pin::Pin;

use protocol_products::merkle_commitment::MerkleRoot;

use crate::acceptance::{DiscoveryAcceptedForms, SeederMapChainServiceForms};
use crate::aggregate::{
    AggregateDiscoveryParams, DiscoveryMemberDeclarationMap, DiscoveryMemberPortMap,
};
use crate::declaration::{
    DiscoveryCandidatePeerSet, DiscoveryIdentifier, DiscoveryInvocationPayload,
    DiscoveryLocatorQuery, DiscoveryStagePlanParams,
};
use crate::error::{DiscoveryError, NonEmptyDiscoverySourceFailures};

/// Direct two-arm family-call return alias yielding [`DiscoveryOutput`] or [`DiscoveryError`] with zero per-function return wrapper (`SW-02`).
pub type DiscoveryCallReturn = Result<DiscoveryOutput, DiscoveryError>;

/// Heap-allocated sendable future returned by [`super::call_discovery`], tying lifetime `'a` strictly to `&'a DiscoveryCallDeps` while taking `params` and `payload` by value (`SW-02`).
pub type DiscoveryCallFuture<'a> = Pin<Box<dyn Future<Output = DiscoveryCallReturn> + Send + 'a>>;

/// Four-slot family-call function-pointer signature for [`super::call_discovery`] (`SW-02`).
pub type CallDiscoveryFn = for<'a> fn(
    &'a DiscoveryCallDeps,
    DiscoveryCallParams,
    DiscoveryCallPayload,
) -> DiscoveryCallFuture<'a>;

/// Private preflight output pairing the validated fresh query with the execution parameters passed into `aggregate_discovery`.
pub(super) struct PreparedCallDispatch {
    /// Fresh multi-homed locator query extracted from `payload.invocation.envelope`.
    pub(super) query: DiscoveryLocatorQuery,
    /// Configured-stage or narrowed single-member `AggregateDiscoveryParams`.
    pub(super) aggregate_params: AggregateDiscoveryParams,
}

/// Private two-arm return alias for pre-dispatch envelope, selection, and configured-stage `QueryReceipt` acceptance checks inside [`super`].
pub(super) type InternalPreparedCallDispatchReturn = Result<PreparedCallDispatch, DiscoveryError>;

/// Closed member-selection execution scope for [`super::call_discovery`] (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-CALL-SELECTION-PROJECTIONS, BRANCH-CLOSED-SET-ORDER
/// // Contract: DiscoveryCallSelection projects canonical mode_name and selected_member values and orders ConfiguredStageSources strictly ahead of SingleMember across DiscoveryIdentifier::ALL.
/// // Arrange: ConfiguredStageSources and SingleMember(DiscoveryIdentifier::SeederMap).
/// // Act: inspect mode_name(), selected_member(), and Ord comparison.
/// // Assert: ConfiguredStageSources yields ("configured_stage_sources", None), SingleMember(SeederMap) yields ("single_member", Some(SeederMap)), and ConfiguredStageSources < SingleMember(SeederMap).
/// use discovery_port::call::DiscoveryCallSelection;
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let stage_scope = DiscoveryCallSelection::ConfiguredStageSources;
/// let single_scope = DiscoveryCallSelection::SingleMember(DiscoveryIdentifier::SeederMap);
///
/// // Act
/// let stage_mode = stage_scope.mode_name();
/// let single_mode = single_scope.mode_name();
///
/// // Assert
/// assert_eq!(stage_mode, "configured_stage_sources");
/// assert_eq!(stage_scope.selected_member(), None);
/// assert_eq!(single_mode, "single_member");
/// assert_eq!(single_scope.selected_member(), Some(DiscoveryIdentifier::SeederMap));
/// assert!(stage_scope < single_scope);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryCallSelection {
    /// Selects the complete non-empty configured-source set on `DiscoveryStagePlanParams::configured_sources()` for concurrent non-authoritative multi-source peer union (`SW-02`).
    ConfiguredStageSources,
    /// Selects one explicit [`DiscoveryIdentifier`] within `DiscoveryStagePlanParams::configured_sources()` while routing through family-owned acceptance and peer admission.
    SingleMember(DiscoveryIdentifier),
}

/// Injected dynamically dispatchable [`IDiscoveryPort`](crate::port::IDiscoveryPort) collaborators keyed by [`DiscoveryIdentifier`] for [`super::call_discovery`] (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2
/// // Contract: DiscoveryCallDeps formats sorted DiscoveryIdentifier::name keys via Debug without requiring a Debug supertrait on dyn IDiscoveryPort.
/// // Arrange: two dyn-compatible IDiscoveryPort collaborators inserted under SeederMap and Local inside DiscoveryMemberPortMap.
/// // Act: construct DiscoveryCallDeps, clone it, and format it via Debug.
/// // Assert: formatted Debug output lists ["local", "seeder_map"] in canonical ascending DiscoveryIdentifier order.
/// use std::sync::Arc;
/// use discovery_port::aggregate::DiscoveryMemberPortMap;
/// use discovery_port::call::DiscoveryCallDeps;
/// use discovery_port::declaration::{
///     DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInvocationPayload,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail,
///     DiscoveryRefusalDetailErrorParams,
/// };
/// use discovery_port::port::{DiscoveryPortCallFuture, DiscoveryPortParams, IDiscoveryPort};
///
/// struct StubCallPort {
///     member: DiscoveryIdentifier,
/// }
///
/// impl IDiscoveryPort for StubCallPort {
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
/// let seeder_port: Arc<dyn IDiscoveryPort> = Arc::new(StubCallPort {
///     member: DiscoveryIdentifier::SeederMap,
/// });
/// let local_port: Arc<dyn IDiscoveryPort> = Arc::new(StubCallPort {
///     member: DiscoveryIdentifier::Local,
/// });
/// let members = DiscoveryMemberPortMap::from([
///     (DiscoveryIdentifier::SeederMap, seeder_port),
///     (DiscoveryIdentifier::Local, local_port),
/// ]);
///
/// // Act
/// let deps = DiscoveryCallDeps { members }.clone();
/// let formatted = format!("{deps:?}");
///
/// // Assert
/// assert_eq!(
///     formatted,
///     "DiscoveryCallDeps { members: [\"local\", \"seeder_map\"] }"
/// );
/// ```
#[derive(Clone)]
pub struct DiscoveryCallDeps {
    /// Ordered map of injected [`IDiscoveryPort`](crate::port::IDiscoveryPort) collaborators holding zero unused handles, zero clocks, and zero locks.
    pub members: DiscoveryMemberPortMap,
}

impl Debug for DiscoveryCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(DiscoveryIdentifier::name)
            .collect();
        f.debug_struct("DiscoveryCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

/// Member-selection scope, static member declarations, validated stage plan parameters, and optional pre-fold `seeder_map` chain-service form summary for [`super::call_discovery`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryCallParams {
    /// Target execution scope (`ConfiguredStageSources` or `SingleMember(DiscoveryIdentifier)`).
    pub selection: DiscoveryCallSelection,
    /// Static `DiscoveryDeclaration` map verified for exact key-and-identifier bijection with `stage_plan.configured_sources()`.
    pub declarations: DiscoveryMemberDeclarationMap,
    /// Validated stage plan parameters fixing configured sources, admitted peer policy, output codec, candidate ceilings, and `seeder_map` settlement-tier floor.
    pub stage_plan: DiscoveryStagePlanParams,
    /// Optional pre-fold `Deployment.locators` chain-service form summary evaluated when [`DiscoveryIdentifier::SeederMap`] (`BS16`, `BS20`) is configured (`None` during runtime receipt checks without chain-service declarations).
    pub seeder_map_chain_service: Option<SeederMapChainServiceForms>,
}

/// Per-run invocation payload and optional prior stage candidate peer set entering [`super::call_discovery`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryCallPayload {
    /// Per-run invocation payload carrying `StageIdempotencyKey` and `DiscoveryInvocationEnvelope` (`Fresh(DiscoveryLocatorQuery)` or `ResumeByKey`).
    pub invocation: DiscoveryInvocationPayload,
    /// Optional previously admitted stage [`DiscoveryCandidatePeerSet`] preserving first-arrival `(object_root, endpoint)` deduplication precedence and prior `contributing_sources` across incremental discovery waves.
    pub existing_peer_set: Option<DiscoveryCandidatePeerSet>,
}

/// Direct family boundary output object returned by [`super::call_discovery`] delivering the stage-admitted deduplicated [`DiscoveryCandidatePeerSet`] alongside admitted descriptors, authenticated target [`MerkleRoot`], succeeded sources, isolated non-authoritative failures, and conserved admission counts (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-OUTPUT-ISOLATED-SOURCE-DOWNCAST-HIT, BRANCH-OUTPUT-ISOLATED-SOURCE-DOWNCAST-MISS
/// // Contract: DiscoveryOutput::downcast_isolated_member_source recovers Some(&E) for a matching isolated opaque member error and returns None for absent members or clean runs.
/// // Arrange: a DiscoveryOutput carrying an isolated DiscoveryDeclarationError::EmptyQueryLocators under DiscoveryIdentifier::Tracker with Dht succeeding.
/// // Act: query downcast_isolated_member_source for Tracker with matching type and for Dht with absent entry.
/// // Assert: Tracker returns Some(&DiscoveryDeclarationError::EmptyQueryLocators) and Dht returns None.
/// use std::collections::BTreeSet;
/// use discovery_port::acceptance::{
///     AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
///     DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, accept_discovery,
/// };
/// use discovery_port::call::DiscoveryOutput;
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSet, DiscoveryCrashRepetition,
///     DiscoveryDeclaration, DiscoveryDeclarationConstructorParams, DiscoveryDeclarationError,
///     DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
///     DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
///     DiscoveryStagePlanParamsConstructorParams, EmptyDiscoveryCandidatePeerSetParams,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryMemberSourceErrorParams, DiscoverySourceFailure,
///     NonEmptyDiscoverySourceFailures, ValidatedDiscoverySourceFailuresParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind,
/// };
///
/// // Arrange
/// let query_form = DiscoveryLocatorQueryForm::RootOnly {
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let dht_decl = DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
///     identifier: DiscoveryIdentifier::Dht,
///     accepted_query_forms: BTreeSet::from([query_form]),
///     emission_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
///     supported_output_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     max_candidates_per_query: 32,
///     inner_service_expectation: DiscoveryInnerServiceExpectation::None,
///     effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///     crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
///     can_raise_post_admission_failure: true,
/// })?;
/// let stage_plan_params = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::FieldFrame,
///         max_candidates_per_source: 32,
///         max_aggregated_candidates: 64,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
/// let accepted_forms = accept_discovery(
///     &AcceptDiscoveryDeps,
///     AcceptDiscoveryParams {
///         declarations: DiscoveryAcceptanceDeclarations::SingleMember(dht_decl),
///         stage_plan_params,
///         seeder_map_chain_service: None,
///     },
///     AcceptDiscoveryPayload {
///         query_form,
///         mode: DiscoveryAcceptanceMode::PreRunFold,
///     },
/// )?;
/// let candidate_peer_set = DiscoveryCandidatePeerSet::empty(
///     EmptyDiscoveryCandidatePeerSetParams {
///         output_form: accepted_forms.stage_output_form,
///     },
/// );
/// let expected_object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let isolated = NonEmptyDiscoverySourceFailures::from_source_failures(
///     ValidatedDiscoverySourceFailuresParams {
///         primary: DiscoverySourceFailure::from_member_source(
///             DiscoveryMemberSourceErrorParams {
///                 disposition: DiscoveryDisposition::PreEffectFailure,
///                 member: DiscoveryIdentifier::Tracker,
///                 source: Box::new(DiscoveryDeclarationError::EmptyQueryLocators),
///             },
///         ),
///         additional: Vec::new(),
///     },
/// );
/// let output = DiscoveryOutput {
///     candidate_peer_set,
///     accepted_forms,
///     expected_object_root,
///     succeeded_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
///     isolated_source_failures: Some(isolated),
///     newly_admitted_count: 0,
///     duplicate_count: 0,
///     capacity_dropped_count: 0,
/// };
///
/// // Act
/// let hit = output.downcast_isolated_member_source::<DiscoveryDeclarationError>(
///     DiscoveryIdentifier::Tracker,
/// );
/// let miss = output.downcast_isolated_member_source::<DiscoveryDeclarationError>(
///     DiscoveryIdentifier::Dht,
/// );
///
/// // Assert
/// assert_eq!(hit, Some(&DiscoveryDeclarationError::EmptyQueryLocators));
/// assert_eq!(miss, None);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct DiscoveryOutput {
    /// Validated stage-admitted [`DiscoveryCandidatePeerSet`] on `DiscoveryOutputSlot::CandidatePeerSet` carrying `accepted_forms.stage_output_form`, unioned `contributing_sources`, and first-arrival-ordered endpoint-deduplicated candidates.
    pub candidate_peer_set: DiscoveryCandidatePeerSet,
    /// Admitted input, per-member, and stage output descriptors and effective candidate ceilings computed by `accept_discovery`.
    pub accepted_forms: DiscoveryAcceptedForms,
    /// Authenticated `64`-byte swarm-object [`MerkleRoot`] receipt-decoded and verified across all locators in `DiscoveryLocatorQuery`.
    pub expected_object_root: MerkleRoot,
    /// Non-empty ordered set of invoked [`DiscoveryIdentifier`]s whose port call, pre-decode `MemberBatchReceipt` acceptance, and per-source peer admission succeeded.
    pub succeeded_sources: BTreeSet<DiscoveryIdentifier>,
    /// Optional non-empty isolated non-authoritative source failures (`ValueRefusal` or `PreEffectFailure`) preserved when at least one sibling configured source succeeded (`SW-02`).
    pub isolated_source_failures: Option<NonEmptyDiscoverySourceFailures>,
    /// Count of distinct newly admitted `CandidatePeerProduct`s appended across all succeeded batches.
    pub newly_admitted_count: usize,
    /// Count of valid duplicate candidate observations suppressed by first-arrival deduplication across all succeeded batches.
    pub duplicate_count: usize,
    /// Count of valid unique candidate observations omitted after reaching `max_aggregated_candidates` across all succeeded batches.
    pub capacity_dropped_count: usize,
}
