//! Public closed failure-classification identifiers, slot-form mismatch descriptors, family refusal details, single-source and exhausted-source failure containers, return aliases, and uniquely owned thread-safe [`DiscoveryError`] surface for [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, StageIdempotencyKey};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, DiscoverySourceId, PeerIpReachability,
    SwarmLocatorsError,
};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclarationError, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
    DiscoveryOutputSlot,
};

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryErrorDomain {
    /// Closed [`DiscoveryErrorDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`DiscoveryDisposition`] domain (`"disposition"`, wire code `2`).
    Disposition,
    /// Closed [`DiscoveryAggregationFailurePolicy`] domain (`"aggregation_failure_policy"`, wire code `3`).
    AggregationFailurePolicy,
    /// Closed [`DiscoveryErrorCauseKind`] domain (`"cause_kind"`, wire code `4`).
    CauseKind,
    /// Closed [`DiscoveryRefusalKind`] domain (`"refusal_kind"`, wire code `5`).
    RefusalKind,
}

/// Two-arm boundary admission return type for [`DiscoveryErrorDomain`].
pub type DiscoveryErrorDomainAdmissionReturn =
    Result<DiscoveryErrorDomain, DiscoveryErrorIdentifierAdmissionError>;

/// Concrete-independent failure disposition across `discovery-port` and its non-authoritative adapters (`SW-02`), ordered in ascending severity so `Ord::max` yields the stage disposition across concurrent source failures.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-ISOLATE-NON-AUTHORITATIVE, BRANCH-DISPOSITION-ABORT-STAGE-IMMEDIATELY
/// // Contract: DiscoveryDisposition orders failure severities from ValueRefusal to AmbiguousInFlightFailure, round-trips spellings and nonzero wire codes, and classifies source isolation vs immediate stage abort.
/// // Arrange: DiscoveryDisposition::PreEffectFailure and DiscoveryDisposition::SettledPostEffectFailure.
/// // Act: inspect name(), wire_code(), aggregation_policy(), Ord::max, and round-trip via try_from_name and try_from_wire_code.
/// // Assert: PreEffectFailure isolates non-authoritative sources ("pre_effect_failure", 2_u8), SettledPostEffectFailure aborts immediately ("settled_post_effect_failure", 3_u8), Ord::max selects SettledPostEffectFailure, and admissions round-trip.
/// use discovery_port::error::{
///     DiscoveryAggregationFailurePolicy, DiscoveryDisposition,
///     DiscoveryErrorIdentifierAdmissionError,
/// };
///
/// // Arrange
/// let isolated = DiscoveryDisposition::PreEffectFailure;
/// let aborting = DiscoveryDisposition::SettledPostEffectFailure;
///
/// // Act
/// let isolated_policy = isolated.aggregation_policy();
/// let aborting_policy = aborting.aggregation_policy();
/// let stage_max = Ord::max(isolated, aborting);
/// let by_name = DiscoveryDisposition::try_from_name(isolated.name())?;
/// let by_code = DiscoveryDisposition::try_from_wire_code(aborting.wire_code())?;
///
/// // Assert
/// assert_eq!(isolated.name(), "pre_effect_failure");
/// assert_eq!(isolated.wire_code(), 2_u8);
/// assert_eq!(
///     isolated_policy,
///     DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
/// );
/// assert_eq!(aborting.name(), "settled_post_effect_failure");
/// assert_eq!(aborting.wire_code(), 3_u8);
/// assert_eq!(
///     aborting_policy,
///     DiscoveryAggregationFailurePolicy::AbortStageImmediately
/// );
/// assert_eq!(stage_max, DiscoveryDisposition::SettledPostEffectFailure);
/// assert_eq!(by_name, DiscoveryDisposition::PreEffectFailure);
/// assert_eq!(by_code, DiscoveryDisposition::SettledPostEffectFailure);
/// # Ok::<(), DiscoveryErrorIdentifierAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryDisposition {
    /// Payload or service refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Failure before any irreversible effect enters in-flight store custody (`"pre_effect_failure"`, wire code `2`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, wire code `3`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`DiscoveryDisposition`].
pub type DiscoveryDispositionAdmissionReturn =
    Result<DiscoveryDisposition, DiscoveryErrorIdentifierAdmissionError>;

/// Closed non-authoritative source-isolation policy governing whether a member failure is isolated while sibling sources remain or aborts stage aggregation fail-closed (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryAggregationFailurePolicy {
    /// Isolates a failing non-authoritative source while sibling configured sources remain (`"isolate_non_authoritative_source"`, wire code `1`).
    IsolateNonAuthoritativeSource,
    /// Aborts stage aggregation immediately fail-closed (`"abort_stage_immediately"`, wire code `2`).
    AbortStageImmediately,
}

/// Two-arm boundary admission return type for [`DiscoveryAggregationFailurePolicy`].
pub type DiscoveryAggregationFailurePolicyAdmissionReturn =
    Result<DiscoveryAggregationFailurePolicy, DiscoveryErrorIdentifierAdmissionError>;

/// Closed canonical cause classifier for [`DiscoveryError`] instrumentation events without `Debug` formatting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryErrorCauseKind {
    /// Single-source opaque member error (`"opaque_member_source"`, wire code `1`).
    OpaqueMemberSource,
    /// Closed family-level refusal detail (`"family_refusal_detail"`, wire code `2`).
    FamilyRefusalDetail,
    /// Multi-source exhausted non-authoritative failure aggregate (`"exhausted_non_authoritative_sources"`, wire code `3`).
    ExhaustedNonAuthoritativeSources,
}

/// Two-arm boundary admission return type for [`DiscoveryErrorCauseKind`].
pub type DiscoveryErrorCauseKindAdmissionReturn =
    Result<DiscoveryErrorCauseKind, DiscoveryErrorIdentifierAdmissionError>;

/// Closed discriminant identifier naming every [`DiscoveryRefusalDetail`] variant (`1_u8..=15_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryRefusalKind {
    /// Slot form descriptor mismatch (`"receipt_form_refusal"`, wire code `1`).
    ReceiptFormRefusal,
    /// Unselected discovery member identifier (`"unselected_identifier"`, wire code `2`).
    UnselectedIdentifier,
    /// Data-only replayed settlement failure outcome (`"replayed_failure"`, wire code `3`).
    ReplayedFailure,
    /// Active in-flight lease conflict (`"live_lease_conflict"`, wire code `4`).
    LiveLeaseConflict,
    /// Idempotency-key input fingerprint mismatch (`"key_payload_mismatch"`, wire code `5`).
    KeyPayloadMismatch,
    /// Duplicate claim of an already-claimed single-use output (`"already_claimed_single_use_output"`, wire code `6`).
    AlreadyClaimedSingleUseOutput,
    /// `ResumeByKey` invocation envelope on read-only non-irreversible discovery (`"unsupported_resume_envelope"`, wire code `7`).
    UnsupportedResumeEnvelope,
    /// Propagated [`DiscoveryDeclarationError`] (`"declaration"`, wire code `8`).
    Declaration,
    /// Propagated [`SwarmLocatorsError`] (`"swarm_locators"`, wire code `9`).
    SwarmLocators,
    /// Propagated [`DiscoverySourceAggregationError`] (`"source_aggregation"`, wire code `10`).
    SourceAggregation,
    /// Multi-homed query locators addressing distinct object roots (`"query_object_root_mismatch"`, wire code `11`).
    QueryObjectRootMismatch,
    /// Candidate peer object root mismatch against query target (`"candidate_object_root_mismatch"`, wire code `12`).
    CandidateObjectRootMismatch,
    /// Candidate peer commitment scheme mismatch against query target (`"candidate_commitment_scheme_mismatch"`, wire code `13`).
    CandidateCommitmentSchemeMismatch,
    /// Candidate peer `DiscoverySourceId` disagreeing with emitting `DiscoveryIdentifier` (`"candidate_source_attribution_mismatch"`, wire code `14`).
    CandidateSourceAttributionMismatch,
    /// Candidate peer endpoint violating stage reachability policy (`"disallowed_candidate_peer_endpoint"`, wire code `15`).
    DisallowedCandidatePeerEndpoint,
}

/// Two-arm boundary admission return type for [`DiscoveryRefusalKind`].
pub type DiscoveryRefusalKindAdmissionReturn =
    Result<DiscoveryRefusalKind, DiscoveryErrorIdentifierAdmissionError>;

/// Closed slot-form mismatch descriptor carrying typed input/output slot identifiers and bounded form descriptors over [`crate::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryReceiptSlotFormMismatch {
    /// Input locator-query form descriptor rejected by member or stage acceptance.
    InputLocatorQuery {
        /// Typed discovery input slot identifier.
        slot: DiscoveryInputSlot,
        /// Received locator-query form descriptor.
        received_form: DiscoveryLocatorQueryForm,
    },
    /// Per-member candidate-batch output form descriptor mismatch against computed declaration form.
    MemberCandidateBatch {
        /// Typed discovery output slot identifier.
        slot: DiscoveryOutputSlot,
        /// Expected per-member output form descriptor.
        expected_form: DiscoveryMemberOutputForm,
        /// Received per-member output form descriptor.
        received_form: DiscoveryMemberOutputForm,
    },
    /// Stage-level aggregated candidate-peer-set form descriptor mismatch against stage plan form.
    StageCandidatePeerSet {
        /// Typed discovery output slot identifier.
        slot: DiscoveryOutputSlot,
        /// Expected stage candidate-peer-set form descriptor.
        expected_form: DiscoveryCandidatePeerSetForm,
        /// Received stage candidate-peer-set form descriptor.
        received_form: DiscoveryCandidatePeerSetForm,
    },
}

/// Typed boundary admission refusal for [`super`] closed identifier spellings and `u8` wire codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryErrorIdentifierAdmissionError {
    /// Unrecognized boundary identifier spelling in `domain`.
    IdentifierName {
        /// Target closed identifier domain.
        domain: DiscoveryErrorDomain,
        /// Rejected boundary text.
        unrecognized_name: String,
    },
    /// Zero sentinel or out-of-range `u8` wire code in `domain`.
    WireCode {
        /// Target closed identifier domain.
        domain: DiscoveryErrorDomain,
        /// Rejected wire code byte.
        wire_code: u8,
    },
}

/// Typed structural refusal surfaced by [`NonEmptyDiscoverySourceFailures::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoverySourceAggregationError {
    /// Candidate failure map contained zero failing discovery sources.
    EmptySourceFailures,
    /// Candidate failure map attempted to nest an [`DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources`] entry under `member`.
    NestedExhaustedSources {
        /// Map key holding the nested multi-source aggregate.
        member: DiscoveryIdentifier,
    },
    /// Single-source failure carried `Some(actual_member)` disagreeing with its `expected_member` map key.
    MemberKeyMismatch {
        /// `BTreeMap` key under which the failure was inserted.
        expected_member: DiscoveryIdentifier,
        /// Conflicting member attribution carried on the failure entry.
        actual_member: DiscoveryIdentifier,
    },
}

/// Closed family-level peer-discovery refusal detail used wherever no live opaque member error exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryRefusalDetail {
    /// Input or output slot form descriptor mismatch.
    ReceiptFormRefusal {
        /// Typed slot and form mismatch descriptor.
        mismatch: DiscoveryReceiptSlotFormMismatch,
    },
    /// Selected discovery member identifier is absent from configured stage or port map.
    UnselectedIdentifier {
        /// Unselected discovery member identifier.
        identifier: DiscoveryIdentifier,
    },
    /// Data-only settled failure outcome replayed from durable idempotency custody with zero stored errors or codes.
    ReplayedFailure {
        /// Narrowed data-only lease-fenced settled-failure outcome record.
        outcome: ObservedSettlementOutcome,
    },
    /// Concurrent live in-flight lease conflict on the stage idempotency key.
    LiveLeaseConflict,
    /// Retry payload fingerprint disagreed with the recorded stage input fingerprint.
    KeyPayloadMismatch,
    /// Retry attempted to re-claim a single-use output slot already delivered and erased.
    AlreadyClaimedSingleUseOutput,
    /// `DiscoveryInvocationEnvelope::ResumeByKey` supplied to a read-only non-irreversible discovery call.
    UnsupportedResumeEnvelope {
        /// Invocation idempotency key that requested key-only resume.
        idempotency_key: StageIdempotencyKey,
        /// Read-only effect posture refusing resume-by-key custody.
        effect_posture: DiscoveryEffectPosture,
    },
    /// Underlying [`DiscoveryDeclarationError`] propagated unchanged.
    Declaration(DiscoveryDeclarationError),
    /// Underlying [`SwarmLocatorsError`] propagated unchanged.
    SwarmLocators(SwarmLocatorsError),
    /// Underlying [`DiscoverySourceAggregationError`] propagated unchanged.
    SourceAggregation(DiscoverySourceAggregationError),
    /// Multi-homed locator query addressed distinct swarm object roots.
    QueryObjectRootMismatch {
        /// Primary locator's target [`MerkleRoot`].
        expected_root: MerkleRoot,
        /// Secondary locator's conflicting [`MerkleRoot`].
        actual_root: MerkleRoot,
    },
    /// Candidate peer batch contained an entry bound to a different [`MerkleRoot`] than the query target.
    CandidateObjectRootMismatch {
        /// Emitting discovery source identifier.
        source: DiscoveryIdentifier,
        /// Expected query target [`MerkleRoot`].
        expected_root: MerkleRoot,
        /// Conflicting candidate [`MerkleRoot`].
        actual_root: MerkleRoot,
    },
    /// Candidate peer batch or entry carried a [`CommitmentSchemeId`] disagreeing with the query scheme.
    CandidateCommitmentSchemeMismatch {
        /// Emitting discovery source identifier.
        source: DiscoveryIdentifier,
        /// Expected query [`CommitmentSchemeId`].
        expected_scheme_id: CommitmentSchemeId,
        /// Conflicting candidate [`CommitmentSchemeId`].
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Decoded candidate peer carried a [`DiscoverySourceId`] disagreeing with the emitting adapter's [`DiscoveryIdentifier`].
    CandidateSourceAttributionMismatch {
        /// Emitting adapter's [`DiscoveryIdentifier`].
        expected_source: DiscoveryIdentifier,
        /// Conflicting decoded [`DiscoverySourceId`] tag.
        actual_source_id: DiscoverySourceId,
    },
    /// Decoded candidate peer endpoint violated the stage's required [`CandidatePeerPolicy`].
    DisallowedCandidatePeerEndpoint {
        /// Emitting discovery source identifier.
        source: DiscoveryIdentifier,
        /// Stage-required candidate peer reachability policy.
        required_policy: CandidatePeerPolicy,
        /// Transport address family of the rejected endpoint.
        endpoint_kind: CandidatePeerEndpointKind,
        /// Classified IP reachability when `endpoint_kind` is IPv4 or IPv6 (`None` for `OverlayRelay`).
        ip_reachability: Option<PeerIpReachability>,
    },
}

/// Uniquely owned, thread-safe opaque member error boxed by a concrete or adapter (`zero Arc/Rc`).
pub type OpaqueDiscoveryMemberSource = Box<dyn Error + Send + Sync + 'static>;

/// Ordered candidate per-member failure map supplied to [`NonEmptyDiscoverySourceFailures::try_new`].
pub type DiscoveryCandidateSourceFailureMap = BTreeMap<DiscoveryIdentifier, DiscoveryError>;

/// Validated ordered per-member failure map held inside [`NonEmptyDiscoverySourceFailures`].
pub type DiscoverySourceFailureMap = BTreeMap<DiscoveryIdentifier, DiscoverySourceFailure>;

/// Two-arm return type for [`NonEmptyDiscoverySourceFailures::try_new`].
pub type NonEmptyDiscoverySourceFailuresTryNewReturn =
    Result<NonEmptyDiscoverySourceFailures, DiscoverySourceAggregationError>;

pub(super) type InternalSingleSourceAdmissionReturn =
    Result<DiscoverySourceFailure, DiscoverySourceAggregationError>;

/// Parameters constructing a single-source opaque-member failure via [`DiscoverySourceFailure::from_member_source`] or [`DiscoveryError::from_member_source`].
#[derive(Debug)]
pub struct DiscoveryMemberSourceErrorParams {
    /// Concrete-independent failure disposition for this source failure.
    pub disposition: DiscoveryDisposition,
    /// Emitting discovery member identifier.
    pub member: DiscoveryIdentifier,
    /// Uniquely owned thread-safe opaque member error source.
    pub source: OpaqueDiscoveryMemberSource,
}

/// Parameters constructing a single-source family-refusal failure via [`DiscoverySourceFailure::from_refusal_detail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryMemberRefusalErrorParams {
    /// Concrete-independent failure disposition for this source refusal.
    pub disposition: DiscoveryDisposition,
    /// Emitting discovery member identifier.
    pub member: DiscoveryIdentifier,
    /// Closed family-level refusal detail.
    pub detail: DiscoveryRefusalDetail,
}

/// Parameters constructing a family-refusal [`DiscoveryError`] via [`DiscoveryError::from_refusal_detail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryRefusalDetailErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: DiscoveryDisposition,
    /// Optional member attribution (`None` for stage-level refusals prior to or spanning member dispatch).
    pub member: Option<DiscoveryIdentifier>,
    /// Closed family-level refusal detail.
    pub detail: DiscoveryRefusalDetail,
}

/// Parameters constructing an exhausted-sources [`DiscoveryError`] via [`DiscoveryError::from_exhausted_sources`].
#[derive(Debug, PartialEq, Eq)]
pub struct DiscoveryExhaustedSourcesErrorParams {
    /// Validated non-empty map of per-source non-authoritative failures.
    pub exhausted: NonEmptyDiscoverySourceFailures,
}

#[derive(Debug)]
pub(super) enum DiscoverySourceFailureCause {
    OpaqueMemberSource(OpaqueDiscoveryMemberSource),
    FamilyRefusalDetail(DiscoveryRefusalDetail),
}

/// Uniquely owned thread-safe failure record for one non-authoritative discovery source (`!Clone`, zero `Arc`/`Rc`).
#[derive(Debug)]
pub struct DiscoverySourceFailure {
    pub(super) disposition: DiscoveryDisposition,
    pub(super) member: DiscoveryIdentifier,
    pub(super) cause: DiscoverySourceFailureCause,
}

/// Constructor parameters for [`NonEmptyDiscoverySourceFailures::try_new`].
#[derive(Debug)]
pub struct NonEmptyDiscoverySourceFailuresConstructorParams {
    /// Candidate single-source failures keyed by [`DiscoveryIdentifier`] (`1..=MAX_CONFIGURED_DISCOVERY_SOURCES`).
    pub failures: DiscoveryCandidateSourceFailureMap,
}

/// Validated single-source failure parameters consumed by [`NonEmptyDiscoverySourceFailures::from_source_failures`].
#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedDiscoverySourceFailuresParams {
    /// Primary single-source failure guaranteeing a non-empty failure map.
    pub primary: DiscoverySourceFailure,
    /// Additional single-source failures retained by first-occurrence [`DiscoveryIdentifier`] attribution.
    pub additional: Vec<DiscoverySourceFailure>,
}

/// Validated non-empty map of per-source discovery failures synthesizing `Ord::max` [`DiscoveryDisposition`] when every configured non-authoritative source fails (`SW-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-EXHAUSTED-SOURCES-TRY-NEW-VALID, BRANCH-EXHAUSTED-SOURCES-INSPECT-AND-DOWNCAST-HIT, BRANCH-DISCOVERY-ERROR-FROM-EXHAUSTED-SOURCES@v2, BRANCH-DISCOVERY-ERROR-DOWNCAST-EXHAUSTED-MATCH
/// // Contract: NonEmptyDiscoverySourceFailures::try_new synthesizes Ord::max disposition across failing configured sources and preserves per-source opaque member downcasting inside pointer-sized DiscoveryError.
/// // Arrange: ValueRefusal family-refusal error on Dht and PreEffectFailure opaque DiscoveryDeclarationError::EmptyQueryLocators source on SeederMap.
/// // Act: construct NonEmptyDiscoverySourceFailures via try_new, wrap in DiscoveryError::from_exhausted_sources, and downcast SeederMap's opaque member error.
/// // Assert: DiscoveryError is pointer-sized, synthesized disposition is PreEffectFailure, cause_kind is ExhaustedNonAuthoritativeSources, failure_count is 2, minimum_ordered_failure is Dht, direct downcast_member_source is None, and downcast_source_member_error recovers EmptyQueryLocators.
/// use std::collections::BTreeMap;
/// use discovery_port::declaration::{DiscoveryDeclarationError, DiscoveryIdentifier};
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryErrorCauseKind,
///     DiscoveryExhaustedSourcesErrorParams, DiscoveryMemberSourceErrorParams,
///     DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
///     DiscoverySourceAggregationError, NonEmptyDiscoverySourceFailures,
///     NonEmptyDiscoverySourceFailuresConstructorParams,
/// };
///
/// // Arrange
/// let dht_err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
///     disposition: DiscoveryDisposition::ValueRefusal,
///     member: Some(DiscoveryIdentifier::Dht),
///     detail: DiscoveryRefusalDetail::UnselectedIdentifier {
///         identifier: DiscoveryIdentifier::Dht,
///     },
/// });
/// let seeder_err = DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
///     disposition: DiscoveryDisposition::PreEffectFailure,
///     member: DiscoveryIdentifier::SeederMap,
///     source: Box::new(DiscoveryDeclarationError::EmptyQueryLocators),
/// });
///
/// // Act
/// let exhausted = NonEmptyDiscoverySourceFailures::try_new(
///     NonEmptyDiscoverySourceFailuresConstructorParams {
///         failures: BTreeMap::from([
///             (DiscoveryIdentifier::Dht, dht_err),
///             (DiscoveryIdentifier::SeederMap, seeder_err),
///         ]),
///     },
/// )?;
/// let stage_err = DiscoveryError::from_exhausted_sources(
///     DiscoveryExhaustedSourcesErrorParams { exhausted },
/// );
///
/// // Assert
/// assert_eq!(std::mem::size_of::<DiscoveryError>(), std::mem::size_of::<usize>());
/// assert_eq!(stage_err.disposition(), DiscoveryDisposition::PreEffectFailure);
/// assert_eq!(
///     stage_err.cause_kind(),
///     DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources
/// );
/// assert_eq!(
///     stage_err
///         .exhausted_sources()
///         .map(NonEmptyDiscoverySourceFailures::failure_count),
///     Some(2)
/// );
/// assert_eq!(
///     stage_err
///         .exhausted_sources()
///         .map(|set| set.minimum_ordered_failure().member()),
///     Some(DiscoveryIdentifier::Dht)
/// );
/// assert_eq!(
///     stage_err.downcast_member_source::<DiscoveryDeclarationError>(),
///     None
/// );
/// assert_eq!(
///     stage_err.downcast_source_member_error::<DiscoveryDeclarationError>(
///         DiscoveryIdentifier::SeederMap
///     ),
///     Some(&DiscoveryDeclarationError::EmptyQueryLocators)
/// );
/// # Ok::<(), DiscoverySourceAggregationError>(())
/// ```
#[derive(Debug)]
pub struct NonEmptyDiscoverySourceFailures {
    pub(super) synthesized_disposition: DiscoveryDisposition,
    pub(super) minimum_member: DiscoveryIdentifier,
    pub(super) failures: DiscoverySourceFailureMap,
}

#[derive(Debug)]
pub(super) enum DiscoveryErrorRepr {
    OpaqueMemberSource(DiscoverySourceFailure),
    FamilyRefusalDetail {
        disposition: DiscoveryDisposition,
        member: Option<DiscoveryIdentifier>,
        detail: DiscoveryRefusalDetail,
    },
    ExhaustedNonAuthoritativeSources(NonEmptyDiscoverySourceFailures),
}

/// Concrete-independent, uniquely owned, pointer-sized thread-safe family error for `discovery-port` (`Send + Sync + 'static`, `!Clone`, zero `Arc`/`Rc`, zero concrete variants, zero raw secrets).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-REFUSAL-DETAIL-KIND@v2, BRANCH-DISCOVERY-ERROR-FROM-REFUSAL-DETAIL@v2, BRANCH-DISCOVERY-ERROR-OUTER-EQUALITY@v2
/// // Contract: DiscoveryError boxes its representation to pointer size (<= 128 bytes) and carries narrowed ObservedSettlementOutcome on ReplayedFailure with deterministic outer equality.
/// // Arrange: a causal ObservedSettlementOutcome at 1_700_000_004_000 observing DeadlineElapsedUnfulfilled at 1_700_000_003_000.
/// // Act: construct two stage-level ReplayedFailure DiscoveryError instances via DiscoveryError::from_refusal_detail.
/// // Assert: DiscoveryError is pointer-sized, projects ReplayedFailure kind and SettledPostEffectFailure disposition, and compares equal across matching outer refusal details.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyPrimitiveError, ObservedServiceSettlement,
///     ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
///     ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
///     SettlementOutcomeRecordVersion,
/// };
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail,
///     DiscoveryRefusalDetailErrorParams, DiscoveryRefusalKind,
/// };
///
/// // Arrange
/// let observation = ObservedServiceSettlement::try_new(
///     ObservedServiceSettlementConstructorParams {
///         fact_kind: ObservedSettlementFactKind::DeadlineElapsedUnfulfilled,
///         observed_at_unix_millis: 1_700_000_003_000,
///         observed_fact_bytes: b"dht-timeout".to_vec(),
///     },
/// )?;
/// let outcome = ObservedSettlementOutcome::try_new(
///     ObservedSettlementOutcomeConstructorParams {
///         record_version: SettlementOutcomeRecordVersion::V1,
///         fencing_token: FencingToken::initial(),
///         settled_at_unix_millis: 1_700_000_004_000,
///         observation,
///     },
/// )?;
///
/// // Act
/// let first = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
///     disposition: DiscoveryDisposition::SettledPostEffectFailure,
///     member: None,
///     detail: DiscoveryRefusalDetail::ReplayedFailure {
///         outcome: outcome.clone(),
///     },
/// });
/// let second = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
///     disposition: DiscoveryDisposition::SettledPostEffectFailure,
///     member: None,
///     detail: DiscoveryRefusalDetail::ReplayedFailure { outcome },
/// });
///
/// // Assert
/// assert_eq!(std::mem::size_of::<DiscoveryError>(), std::mem::size_of::<usize>());
/// assert!(std::mem::size_of::<DiscoveryError>() <= 128);
/// assert_eq!(first.disposition(), DiscoveryDisposition::SettledPostEffectFailure);
/// assert_eq!(first.refusal_kind(), Some(DiscoveryRefusalKind::ReplayedFailure));
/// assert_eq!(first, second);
/// # Ok::<(), IdempotencyPrimitiveError>(())
/// ```
#[derive(Debug)]
pub struct DiscoveryError {
    pub(super) repr: Box<DiscoveryErrorRepr>,
}
