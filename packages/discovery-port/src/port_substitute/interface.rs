//! Public constants, closed domain/fault/mode/malicious/check identifiers, bounded endpoint-batch and per-object state value objects, adversarial/state/scripted-step enums, [`DiscoveryPortSubstitute`] surface, and uniquely owned thread-safe errors for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, DiscoverySourceId, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorsError,
};

use crate::declaration::{
    DiscoveryDeclaration, DiscoveryIdentifier, DiscoveryLocatorQueryForm,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParams,
};
use crate::error::DiscoveryError;

/// Maximum distinct swarm-object [`MerkleRoot`] entries retained simultaneously inside [`DiscoveryPortSubstitute`] (`64`).
pub const MAX_SUBSTITUTE_TRACKED_OBJECTS: usize = 64;

/// Maximum ordered [`CandidatePeerEndpoint`] observations stored per tracked object (`256`, matching `MAX_CANDIDATES_PER_SOURCE_LIMIT`).
pub const MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT: usize = 256;

/// Maximum queued per-call transitions held inside [`DiscoveryPortSubstitute`] (`64`).
pub const MAX_SUBSTITUTE_SCRIPTED_STEPS: usize = 64;

/// Maximum [`DiscoverySubstituteInvocationRecord`] entries retained in the FIFO inspection ring buffer (`256`).
pub const MAX_SUBSTITUTE_RECORDED_INVOCATIONS: usize = 256;

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryPortSubstituteDomain {
    /// Closed [`DiscoveryPortSubstituteDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`DiscoveryOuterEdgeFault`] domain (`"outer_edge_fault"`, wire code `2`).
    OuterEdgeFault,
    /// Closed [`DiscoverySubstituteServiceMode`] domain (`"service_mode"`, wire code `3`).
    ServiceMode,
    /// Closed [`DiscoveryMaliciousBehaviorKind`] domain (`"malicious_kind"`, wire code `4`).
    MaliciousKind,
    /// Closed [`DiscoveryPortContractCheck`] domain (`"port_contract_check"`, wire code `5`).
    PortContractCheck,
}

/// Two-arm boundary admission return type for [`DiscoveryPortSubstituteDomain`].
pub type DiscoveryPortSubstituteDomainAdmissionReturn =
    Result<DiscoveryPortSubstituteDomain, DiscoveryPortSubstituteError>;

/// Closed outer-edge service failure mode injected by [`DiscoveryPortSubstitute`] (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-OUTER-EDGE-FAULT-DISPOSITION-PRE-EFFECT, BRANCH-OUTER-EDGE-FAULT-DISPOSITION-VALUE-REFUSAL
/// // Contract: DiscoveryOuterEdgeFault round-trips canonical spellings and nonzero wire codes and classifies pre-effect vs value-refusal dispositions.
/// // Arrange: TransportUnavailable and RemoteProtocolCorruption outer-edge faults.
/// // Act: inspect name(), wire_code(), disposition(), and admit via try_from_name and try_from_wire_code.
/// // Assert: TransportUnavailable ("transport_unavailable", 1_u8, PreEffectFailure) and RemoteProtocolCorruption ("remote_protocol_corruption", 4_u8, ValueRefusal) match Display, round-trip via try_from_name and try_from_wire_code, and satisfy transient < corrupt.
/// use discovery_port::error::DiscoveryDisposition;
/// use discovery_port::port_substitute::{
///     DiscoveryOuterEdgeFault, DiscoveryPortSubstituteError,
/// };
///
/// // Arrange
/// let transient = DiscoveryOuterEdgeFault::TransportUnavailable;
/// let corrupt = DiscoveryOuterEdgeFault::RemoteProtocolCorruption;
///
/// // Act
/// let by_name = DiscoveryOuterEdgeFault::try_from_name(transient.name())?;
/// let by_code = DiscoveryOuterEdgeFault::try_from_wire_code(corrupt.wire_code())?;
///
/// // Assert
/// assert_eq!(transient.name(), "transport_unavailable");
/// assert_eq!(transient.to_string(), "transport_unavailable");
/// assert_eq!(transient.wire_code(), 1_u8);
/// assert_eq!(transient.disposition(), DiscoveryDisposition::PreEffectFailure);
/// assert_eq!(corrupt.name(), "remote_protocol_corruption");
/// assert_eq!(corrupt.to_string(), "remote_protocol_corruption");
/// assert_eq!(corrupt.wire_code(), 4_u8);
/// assert_eq!(corrupt.disposition(), DiscoveryDisposition::ValueRefusal);
/// assert_eq!(by_name, DiscoveryOuterEdgeFault::TransportUnavailable);
/// assert_eq!(by_code, DiscoveryOuterEdgeFault::RemoteProtocolCorruption);
/// assert!(transient < corrupt);
/// # Ok::<(), DiscoveryPortSubstituteError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryOuterEdgeFault {
    /// Transient outer-edge transport unreachability mapped to `PreEffectFailure` (`"transport_unavailable"`, wire code `1`).
    TransportUnavailable,
    /// Elapsed call deadline prior to any effect mapped to `PreEffectFailure` (`"request_deadline_elapsed"`, wire code `2`).
    RequestDeadlineElapsed,
    /// Definitive post-admission remote target refusal mapped to `ValueRefusal` (`"remote_target_refusal"`, wire code `3`).
    RemoteTargetRefusal,
    /// Corrupted remote wire response mapped to `ValueRefusal` (`"remote_protocol_corruption"`, wire code `4`).
    RemoteProtocolCorruption,
}

/// Two-arm boundary admission return type for [`DiscoveryOuterEdgeFault`].
pub type DiscoveryOuterEdgeFaultAdmissionReturn =
    Result<DiscoveryOuterEdgeFault, DiscoveryPortSubstituteError>;

/// Closed active service-mode classifier for [`DiscoveryPortSubstitute`] diagnostics and `tracing` events (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoverySubstituteServiceMode {
    /// Healthy available service posture (`"available"`, wire code `1`).
    Available,
    /// Active outer-edge failure posture (`"outer_edge_fault"`, wire code `2`).
    OuterEdgeFault,
    /// Active adversarial batch-injection posture (`"malicious_behavior"`, wire code `3`).
    MaliciousBehavior,
}

/// Two-arm boundary admission return type for [`DiscoverySubstituteServiceMode`].
pub type DiscoverySubstituteServiceModeAdmissionReturn =
    Result<DiscoverySubstituteServiceMode, DiscoveryPortSubstituteError>;

/// Closed discriminant identifier naming every [`DiscoveryMaliciousBehavior`] injection mode (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryMaliciousBehaviorKind {
    /// Adversarial bogon, port-`0`, SSRF, or all-zero relay endpoints (`"malicious_wire_endpoints"`, wire code `1`).
    MaliciousWireEndpoints,
    /// Candidate batch committed to a conflicting [`MerkleRoot`] (`"conflicting_object_root"`, wire code `2`).
    ConflictingObjectRoot,
    /// Candidate batch tagged with a spoofed [`DiscoverySourceId`] (`"spoofed_source_attribution"`, wire code `3`).
    SpoofedSourceAttribution,
    /// Candidate batch declared under a mismatched [`DiscoveryMemberOutputForm`] (`"mismatched_batch_output_form"`, wire code `4`).
    MismatchedBatchOutputForm,
    /// Candidate batch exceeding the effective per-source limit by one (`"oversized_candidate_batch"`, wire code `5`).
    OversizedCandidateBatch,
    /// Deterministically malformed `CandidatePeerProduct` encoding (`"malformed_candidate_encoding"`, wire code `6`).
    MalformedCandidateEncoding,
}

/// Two-arm boundary admission return type for [`DiscoveryMaliciousBehaviorKind`].
pub type DiscoveryMaliciousBehaviorKindAdmissionReturn =
    Result<DiscoveryMaliciousBehaviorKind, DiscoveryPortSubstituteError>;

/// Closed check identifier naming every stage of [`super::run_discovery_port_contract`] (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryPortContractCheck {
    /// Producer-contract conformance sweep (`"producer_conformance"`, wire code `1`).
    ProducerConformance,
    /// Consumer-contract and bounded-refusal sweep (`"consumer_and_boundary_refusals"`, wire code `2`).
    ConsumerAndBoundaryRefusals,
    /// Empty-swarm, stateful announcement, ceiling, and idempotent retry sweep (`"empty_swarm_and_stateful_announcement"`, wire code `3`).
    EmptySwarmAndStatefulAnnouncement,
    /// Outer-edge fault attribution and `ResetAvailable` recovery sweep (`"outer_edge_fault_attribution"`, wire code `4`).
    OuterEdgeFaultAttribution,
    /// Multi-source non-authoritative sibling resilience sweep (`"non_authoritative_sibling_resilience"`, wire code `5`).
    NonAuthoritativeSiblingResilience,
}

/// Two-arm boundary admission return type for [`DiscoveryPortContractCheck`].
pub type DiscoveryPortContractCheckAdmissionReturn =
    Result<DiscoveryPortContractCheck, DiscoveryPortSubstituteError>;

/// Constructor parameters for [`DiscoveryBoundedEndpointBatch::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryBoundedEndpointBatchConstructorParams {
    /// Ordered non-empty candidate peer endpoints (`1..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`).
    pub endpoints: Vec<CandidatePeerEndpoint>,
}

/// Two-arm return type for [`DiscoveryBoundedEndpointBatch::try_new`].
pub type DiscoveryBoundedEndpointBatchTryNewReturn =
    Result<DiscoveryBoundedEndpointBatch, DiscoveryPortSubstituteError>;

/// Infallible single-endpoint parameters for [`DiscoveryBoundedEndpointBatch::from_single`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleEndpointBatchParams {
    /// Single ordered [`CandidatePeerEndpoint`].
    pub endpoint: CandidatePeerEndpoint,
}

/// Infallible two-endpoint parameters for [`DiscoveryBoundedEndpointBatch::from_pair`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairEndpointBatchParams {
    /// First ordered [`CandidatePeerEndpoint`].
    pub primary: CandidatePeerEndpoint,
    /// Second ordered [`CandidatePeerEndpoint`].
    pub secondary: CandidatePeerEndpoint,
}

/// Validated non-empty bounded ordered candidate-peer endpoint batch (`1..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`, `SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryBoundedEndpointBatch {
    pub(super) endpoints: Vec<CandidatePeerEndpoint>,
}

/// Constructor parameters for [`DiscoverySubstituteObjectEntry::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoverySubstituteObjectEntryConstructorParams {
    /// Ordered seeded candidate peer endpoints (`0..=MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`).
    pub endpoints: Vec<CandidatePeerEndpoint>,
    /// Optional deployment-scoped `BS20` `Deployment.locators` hints (`0..=MAX_DISCOVERY_LOCATORS_PER_QUERY`).
    pub chain_deployment_locators: Vec<SwarmLocatorProduct>,
}

/// Two-arm return type for [`DiscoverySubstituteObjectEntry::try_new`].
pub type DiscoverySubstituteObjectEntryTryNewReturn =
    Result<DiscoverySubstituteObjectEntry, DiscoveryPortSubstituteError>;

/// Fieldless unit parameters for [`DiscoverySubstituteObjectEntry::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyDiscoverySubstituteObjectEntryParams;

/// Infallible single-peer parameters for [`DiscoverySubstituteObjectEntry::from_single_peer`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SinglePeerDiscoverySubstituteObjectEntryParams {
    /// Single seeded [`CandidatePeerEndpoint`].
    pub endpoint: CandidatePeerEndpoint,
}

/// Validated per-object tracked state entry held inside [`DiscoveryPortSubstitute`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoverySubstituteObjectEntry {
    pub(super) endpoints: Vec<CandidatePeerEndpoint>,
    pub(super) chain_deployment_locators: Vec<SwarmLocatorProduct>,
}

/// Closed adversarial candidate-batch injection modes executed by [`DiscoveryPortSubstitute`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryMaliciousBehavior {
    /// Emits adversarial wire endpoints encoded under `expected_output_form`.
    MaliciousWireEndpoints {
        /// Ordered non-empty adversarial endpoint batch.
        endpoints: DiscoveryBoundedEndpointBatch,
    },
    /// Emits candidates tagged with the member's `source_id` but bound to `poisoned_root`.
    ConflictingObjectRoot {
        /// Conflicting swarm-object [`MerkleRoot`].
        poisoned_root: MerkleRoot,
        /// Ordered non-empty endpoint batch.
        endpoints: DiscoveryBoundedEndpointBatch,
    },
    /// Emits candidates tagged with `spoofed_source_id` disagreeing with `declaration.identifier().source_id()`.
    SpoofedSourceAttribution {
        /// Conflicting [`DiscoverySourceId`] tag.
        spoofed_source_id: DiscoverySourceId,
        /// Ordered non-empty endpoint batch.
        endpoints: DiscoveryBoundedEndpointBatch,
    },
    /// Emits a candidate batch declared under `override_output_form`.
    MismatchedBatchOutputForm {
        /// Overridden [`DiscoveryMemberOutputForm`].
        override_output_form: DiscoveryMemberOutputForm,
        /// Ordered non-empty endpoint batch.
        endpoints: DiscoveryBoundedEndpointBatch,
    },
    /// Emits `effective_limit + 1` copies of `template_endpoint` when below `MAX_CANDIDATES_PER_SOURCE_LIMIT`.
    OversizedCandidateBatch {
        /// Template endpoint repeated `effective_limit + 1` times.
        template_endpoint: CandidatePeerEndpoint,
    },
    /// Deterministically emits a malformed `CandidatePeerProduct` under `expected_output_form.candidate_peer_form()`.
    MalformedCandidateEncoding {
        /// Deterministic seed driving `arb_malformed_candidate_peer_product_for_form`.
        deterministic_seed: u32,
    },
}

/// Closed active service state for [`DiscoveryPortSubstitute`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoverySubstituteServiceState {
    /// Healthy available discovery source returning seeded object entries.
    Available,
    /// Outer-edge process-boundary failure surfacing [`DiscoverySubstituteMemberError::OuterEdgeFault`].
    OuterEdgeFault(DiscoveryOuterEdgeFault),
    /// Adversarial candidate-batch injection exercising family filtering and non-authoritative isolation.
    Malicious(DiscoveryMaliciousBehavior),
}

/// Closed FIFO scripted per-call transition step queued on [`DiscoveryPortSubstitute`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoverySubstituteScriptedStep {
    /// Applies `state` to one accepted query without modifying `active_state`.
    OneShot {
        /// Service state applied to the next accepted query.
        state: DiscoverySubstituteServiceState,
    },
    /// Transitions `active_state` to `next_state` for the next accepted query and subsequent unscripted calls.
    PersistTransition {
        /// Service state persisted onto `active_state`.
        next_state: DiscoverySubstituteServiceState,
    },
}

/// Infallible initial-state construction parameters for [`DiscoveryPortSubstitute::new_in_state`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortSubstituteStateParams {
    /// Validated static [`DiscoveryDeclaration`] of the real discovery member substituted in memory.
    pub declaration: DiscoveryDeclaration,
    /// Explicit initial [`DiscoverySubstituteServiceState`].
    pub initial_state: DiscoverySubstituteServiceState,
}

/// Fallible bounded construction parameters for [`DiscoveryPortSubstitute::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryPortSubstituteConstructorParams {
    /// Validated static [`DiscoveryDeclaration`] of the substituted discovery member.
    pub declaration: DiscoveryDeclaration,
    /// Explicit initial [`DiscoverySubstituteServiceState`].
    pub initial_state: DiscoverySubstituteServiceState,
    /// Initial bounded map of tracked object entries (`0..=MAX_SUBSTITUTE_TRACKED_OBJECTS`).
    pub initial_objects: BTreeMap<MerkleRoot, DiscoverySubstituteObjectEntry>,
    /// Initial bounded FIFO queue of scripted per-call transitions (`0..=MAX_SUBSTITUTE_SCRIPTED_STEPS`).
    pub scripted_steps: Vec<DiscoverySubstituteScriptedStep>,
}

/// Two-arm return type for [`DiscoveryPortSubstitute::try_new`].
pub type DiscoveryPortSubstituteTryNewReturn =
    Result<DiscoveryPortSubstitute, DiscoveryPortSubstituteError>;

/// Audit record captured for each `IDiscoveryPort::invoke` call on [`DiscoveryPortSubstitute`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoverySubstituteInvocationRecord {
    /// Monotonic `1`-based invocation sequence number.
    pub invocation_sequence: u64,
    /// Caller-supplied [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
    /// Caller-supplied [`DiscoveryStagePlanParams`].
    pub stage_plan_params: DiscoveryStagePlanParams,
    /// Received primary [`DiscoveryLocatorQueryForm`] (`None` on `ResumeByKey`).
    pub received_query_form: Option<DiscoveryLocatorQueryForm>,
    /// Received locator count (`0` on `ResumeByKey`).
    pub received_locator_count: usize,
}

/// Point-in-time cloned inspection snapshot returned by [`DiscoveryPortSubstitute::snapshot`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPortSubstituteSnapshot {
    /// Substituted real [`DiscoveryIdentifier`].
    pub member: DiscoveryIdentifier,
    /// Active [`DiscoverySubstituteServiceState`].
    pub active_state: DiscoverySubstituteServiceState,
    /// Number of tracked swarm objects currently retained (`0..=MAX_SUBSTITUTE_TRACKED_OBJECTS`).
    pub tracked_object_count: usize,
    /// Number of pending FIFO scripted transition steps (`0..=MAX_SUBSTITUTE_SCRIPTED_STEPS`).
    pub pending_scripted_steps: usize,
    /// Cumulative `IDiscoveryPort::invoke` call count tracked via saturating addition.
    pub total_invocation_count: u64,
    /// FIFO ring-buffered audit records (`0..=MAX_SUBSTITUTE_RECORDED_INVOCATIONS`).
    pub recorded_invocations: Vec<DiscoverySubstituteInvocationRecord>,
}

/// Two-arm return type for [`DiscoveryPortSubstitute::snapshot`].
pub type DiscoveryPortSubstituteSnapshotReturn =
    Result<DiscoveryPortSubstituteSnapshot, DiscoveryPortSubstituteError>;

/// Compact state summary returned by synchronous [`DiscoveryPortSubstitute`] mutation operations (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoverySubstituteStateSummary {
    /// Substituted real [`DiscoveryIdentifier`].
    pub member: DiscoveryIdentifier,
    /// Current active [`DiscoverySubstituteServiceMode`].
    pub active_mode: DiscoverySubstituteServiceMode,
    /// Current tracked object count (`0..=MAX_SUBSTITUTE_TRACKED_OBJECTS`).
    pub tracked_object_count: usize,
    /// Current pending scripted step count (`0..=MAX_SUBSTITUTE_SCRIPTED_STEPS`).
    pub pending_scripted_steps: usize,
}

/// Two-arm return type for synchronous [`DiscoveryPortSubstitute`] control mutations.
pub type DiscoverySubstituteMutationReturn =
    Result<DiscoverySubstituteStateSummary, DiscoveryPortSubstituteError>;

/// Parameters for [`DiscoveryPortSubstitute::set_service_state`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetDiscoverySubstituteStateParams {
    /// Replacement active [`DiscoverySubstituteServiceState`].
    pub state: DiscoverySubstituteServiceState,
}

/// Parameters for [`DiscoveryPortSubstitute::enqueue_scripted_steps`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnqueueDiscoverySubstituteStepsParams {
    /// Ordered FIFO transition steps appended to the pending queue.
    pub steps: Vec<DiscoverySubstituteScriptedStep>,
}

/// Parameters for [`DiscoveryPortSubstitute::upsert_object_entry`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UpsertDiscoverySubstituteObjectParams {
    /// Swarm-object [`MerkleRoot`] key.
    pub object_root: MerkleRoot,
    /// Validated per-object candidate endpoints and optional deployment-scoped chain locators.
    pub entry: DiscoverySubstituteObjectEntry,
}

#[derive(Debug)]
pub(super) struct DiscoveryPortSubstituteInnerState {
    pub(super) active_state: DiscoverySubstituteServiceState,
    pub(super) tracked_objects: BTreeMap<MerkleRoot, DiscoverySubstituteObjectEntry>,
    pub(super) tracked_object_order: VecDeque<MerkleRoot>,
    pub(super) scripted_steps: VecDeque<DiscoverySubstituteScriptedStep>,
    pub(super) total_invocation_count: u64,
    pub(super) recorded_invocations: VecDeque<DiscoverySubstituteInvocationRecord>,
}

/// Stateful in-memory [`IDiscoveryPort`](crate::port::IDiscoveryPort) substitute parameterized by a validated [`DiscoveryDeclaration`] over real [`DiscoveryIdentifier`] members (`SW-02`).
#[derive(Debug)]
pub struct DiscoveryPortSubstitute {
    pub(super) declaration: DiscoveryDeclaration,
    pub(super) state: Mutex<DiscoveryPortSubstituteInnerState>,
}

/// Uniquely owned thread-safe error surfaced by [`super`] identifier admissions, bounded value constructors, and [`DiscoveryPortSubstitute`] control methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryPortSubstituteError {
    /// Boundary identifier spelling matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Target closed identifier domain.
        domain: DiscoveryPortSubstituteDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Target closed identifier domain.
        domain: DiscoveryPortSubstituteDomain,
        /// Rejected wire code byte.
        wire_code: u8,
    },
    /// Endpoint batch constructor received zero endpoints.
    EmptyEndpointBatch,
    /// Endpoint list exceeded `MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT`.
    TooManyEndpointsInBatch {
        /// Observed endpoint count.
        actual_count: usize,
        /// Permitted maximum endpoint count (`256`).
        max_count: usize,
    },
    /// Seeded `chain_deployment_locators` exceeded `MAX_DISCOVERY_LOCATORS_PER_QUERY`.
    TooManyChainDeploymentLocators {
        /// Observed locator count.
        actual_count: usize,
        /// Permitted maximum locator count (`16`).
        max_count: usize,
    },
    /// Seeded `chain_deployment_locators` contained a `SwarmLocatorScope::RootOnly` locator.
    RootOnlyChainDeploymentLocator {
        /// Offending `RootOnly` [`SwarmLocatorForm`].
        offending_form: SwarmLocatorForm,
    },
    /// Initial tracked object table exceeded `MAX_SUBSTITUTE_TRACKED_OBJECTS`.
    TooManyTrackedObjects {
        /// Observed object count.
        actual_count: usize,
        /// Permitted maximum object count (`64`).
        max_count: usize,
    },
    /// Initial or enqueued scripted transition count exceeded `MAX_SUBSTITUTE_SCRIPTED_STEPS`.
    TooManyScriptedSteps {
        /// Requested total scripted step count.
        requested_total: usize,
        /// Permitted maximum scripted step count (`64`).
        max_count: usize,
    },
    /// Internal [`DiscoveryPortSubstitute`] `std::sync::Mutex` was poisoned.
    StateLockPoisoned {
        /// Attributed [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
    },
}

/// Uniquely owned thread-safe opaque member error boxed into `OpaqueDiscoveryMemberSource` via [`DiscoveryError::from_member_source`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoverySubstituteMemberError {
    /// Simulated process-boundary outer-edge service failure.
    OuterEdgeFault {
        /// Emitting [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Injected [`DiscoveryOuterEdgeFault`].
        fault: DiscoveryOuterEdgeFault,
        /// Monotonic invocation sequence number.
        invocation_sequence: u64,
    },
    /// Seeded `SeederMap` chain locator form lay outside `expected_chain_locator_forms`.
    InvalidSeededChainLocator {
        /// Emitting [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Monotonic invocation sequence number.
        invocation_sequence: u64,
        /// Offending [`SwarmLocatorForm`].
        offending_form: SwarmLocatorForm,
    },
    /// Seeded `SeederMap` chain locator failed `SwarmLocatorProduct::decode_receipt`.
    MalformedSeededChainLocator {
        /// Emitting [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Monotonic invocation sequence number.
        invocation_sequence: u64,
        /// Underlying [`SwarmLocatorsError`] exposed via `std::error::Error::source`.
        locator_error: SwarmLocatorsError,
    },
    /// Seeded `SeederMap` chain locator decoded to a conflicting object root or deployment identity.
    SeededChainLocatorTargetMismatch {
        /// Emitting [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Monotonic invocation sequence number.
        invocation_sequence: u64,
        /// Expected query target [`MerkleRoot`].
        expected_root: MerkleRoot,
        /// Decoded seeded chain locator [`MerkleRoot`].
        actual_root: MerkleRoot,
    },
    /// `OversizedCandidateBatch` injection requested `effective_limit + 1` at or above `MAX_CANDIDATES_PER_SOURCE_LIMIT`.
    OversizedInjectionAtHardCeiling {
        /// Emitting [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Monotonic invocation sequence number.
        invocation_sequence: u64,
        /// Effective per-source candidate ceiling already at hard maximum.
        effective_limit: usize,
    },
    /// Deterministic malformed-candidate generation failed for `deterministic_seed`.
    MalformedCandidateGenerationFailed {
        /// Emitting [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Monotonic invocation sequence number.
        invocation_sequence: u64,
        /// Deterministic seed passed to `proptest` generator.
        deterministic_seed: u32,
    },
    /// Internal [`DiscoveryPortSubstitute`] `std::sync::Mutex` was poisoned during port invocation.
    StateLockPoisoned {
        /// Emitting [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
    },
}

pub(super) type InternalInvokeOutcomeReturn =
    Result<crate::declaration::DiscoveryMemberCandidateBatch, DiscoveryError>;
pub(super) type InternalSeederMapValidationReturn = Result<(), DiscoveryError>;
