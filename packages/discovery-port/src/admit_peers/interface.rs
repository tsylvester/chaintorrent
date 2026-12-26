//! Public collection, two-arm return, and function-signature aliases alongside four-slot standalone signature structs for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerDeduplicationKey, CandidatePeerProduct, CandidatePeerView,
};

use crate::declaration::{
    DiscoveryCandidatePeerSet, DiscoveryIdentifier, DiscoveryLocatorQuery,
    DiscoveryMemberCandidateBatch, DiscoveryMemberOutputForm, DiscoveryStagePlanParams,
};
use crate::error::DiscoveryError;

/// Deterministically ordered map of expected per-member candidate-batch output forms keyed by [`DiscoveryIdentifier`].
pub type ExpectedDiscoveryMemberOutputFormMap =
    BTreeMap<DiscoveryIdentifier, DiscoveryMemberOutputForm>;

/// Two-arm return type for [`super::admit_peers`].
pub type AdmitPeersReturn = Result<AdmitPeersSuccessReturn, DiscoveryError>;

/// Standalone four-slot function-pointer signature for [`super::admit_peers`].
pub type AdmitPeersFn =
    fn(&AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload) -> AdmitPeersReturn;

/// Private validated existing-set seed state passed between validation stages inside [`super`].
pub(super) struct ValidatedExistingPeerSeed {
    /// First-arrival `(object_root, endpoint)` deduplication keys seeded from `existing_peer_set`.
    pub(super) seen_keys: BTreeSet<CandidatePeerDeduplicationKey>,
    /// Prior contributing discovery sources preserved from `existing_peer_set`.
    pub(super) contributing_sources: BTreeSet<DiscoveryIdentifier>,
    /// First-arrival deduplicated stage-encoded candidates retained from `existing_peer_set`.
    pub(super) admitted_candidates: Vec<CandidatePeerProduct>,
}

/// Private two-arm return alias for multi-homed query locator validation inside [`super`].
pub(super) type InternalValidatedQueryRootReturn = Result<MerkleRoot, DiscoveryError>;

/// Private two-arm return alias for optional `existing_peer_set` validation inside [`super`].
pub(super) type InternalValidatedExistingSeedReturn =
    Result<ValidatedExistingPeerSeed, DiscoveryError>;

/// Private two-arm unit validation return alias inside [`super`].
pub(super) type InternalAdmitPeersUnitReturn = Result<(), DiscoveryError>;

/// Private two-arm decoded candidate-view return alias inside [`super`].
pub(super) type InternalDecodedCandidateViewReturn = Result<CandidatePeerView, DiscoveryError>;

/// Fieldless collaborator slot for [`super::admit_peers`], holding zero injected process-boundary ports (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPeersDeps;

/// Stage-plan and optional per-member output-form expectation parameters for [`super::admit_peers`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitPeersParams {
    /// Validated stage plan parameters fixing configured sources, admitted peer policy, output codec, and candidate ceilings.
    pub stage_plan: DiscoveryStagePlanParams,
    /// Optional per-member output-form expectations keyed by [`DiscoveryIdentifier`] (`BTreeMap::new()` when unconstrained beyond `stage_plan` and `query`).
    pub expected_member_forms: ExpectedDiscoveryMemberOutputFormMap,
}

/// Multi-homed locator query, optional prior stage candidate set, and arrival-ordered per-source candidate batches entering [`super::admit_peers`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitPeersPayload {
    /// Multi-homed swarm-locator query establishing the target [`MerkleRoot`] and commitment scheme.
    pub query: DiscoveryLocatorQuery,
    /// Optional previously admitted stage [`DiscoveryCandidatePeerSet`] seeding first-arrival deduplication and `contributing_sources`.
    pub existing_peer_set: Option<DiscoveryCandidatePeerSet>,
    /// Arrival-ordered sequence of per-source candidate peer batches carrying first-arrival deduplication precedence.
    pub batches: Vec<DiscoveryMemberCandidateBatch>,
}

/// Validated stage-admitted candidate peer set, authenticated target [`MerkleRoot`], and conserved candidate admission counters returned by [`super::admit_peers`] (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, BRANCH-FIRST-ARRIVAL-DUPLICATE-SUPPRESSED, BRANCH-ADMIT-PEERS-UNIQUE-SUCCESS
/// // Contract: admit_peers validates multi-source candidate batches against the query MerkleRoot and stage reachability policy while deduplicating repeated endpoints in first-arrival order.
/// // Arrange: GlobalUnicast stage plan for Dht and Pex, single BitTorrentV1RootOnly query, and Dht + Pex batches sharing 1.1.1.1:6881 plus a distinct Pex peer 8.8.8.8:6881.
/// // Act: invoke admit_peers with AdmitPeersDeps, AdmitPeersParams, and AdmitPeersPayload.
/// // Assert: returns expected_object_root == object_root, newly_admitted_count == 2, duplicate_count == 1, capacity_dropped_count == 0, contributing_sources == {Dht, Pex}, and 2 admitted candidates in first-arrival order (1.1.1.1:6881 attributed to Dht, 8.8.8.8:6881 attributed to Pex).
/// use std::collections::{BTreeMap, BTreeSet};
/// use discovery_port::admit_peers::{
///     AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, admit_peers,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryLocatorQuery,
///     DiscoveryMemberCandidateBatch, DiscoveryMemberCandidateBatchConstructorParams,
///     DiscoveryMemberOutputForm, DiscoveryStagePlanParams,
///     DiscoveryStagePlanParamsConstructorParams, SingleDiscoveryLocatorQueryParams,
///     SingleDiscoveryMemberCandidateBatchParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerEndpoint, CandidatePeerForm,
///     CandidatePeerProduct, CandidatePeerProductConstructorParams, CandidatePeerView,
///     DecodeCandidatePeerParams, DiscoverySourceId, Ipv4PeerEndpoint, SwarmCodecKind,
///     SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
///     SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
/// };
///
/// // Arrange
/// let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form: SwarmLocatorForm::BitTorrentV1RootOnly {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: SwarmCodecKind::FieldFrame,
///     },
///     view: SwarmLocatorView {
///         target: SwarmLocatorTargetView::RootOnly { object_root },
///         addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
///             btih: [0x3A_u8; BTIH_V1_BYTE_LENGTH],
///             magnet_uri: format!("magnet:?xt=urn:btih:{}", "3a".repeat(BTIH_V1_BYTE_LENGTH)),
///         }),
///     },
/// })?;
/// let query = DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams {
///     locator,
/// });
/// let stage_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([
///             DiscoveryIdentifier::Dht,
///             DiscoveryIdentifier::Pex,
///         ]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::FieldFrame,
///         max_candidates_per_source: 16,
///         max_aggregated_candidates: 32,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
/// let raw_form = CandidatePeerForm::ObservedUnfiltered {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let dht_first = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form: raw_form,
///     view: CandidatePeerView {
///         source_id: DiscoverySourceId::Dht,
///         object_root,
///         endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [1, 1, 1, 1],
///             port: 6_881,
///         }),
///     },
/// })?;
/// let pex_duplicate = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form: raw_form,
///     view: CandidatePeerView {
///         source_id: DiscoverySourceId::Pex,
///         object_root,
///         endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [1, 1, 1, 1],
///             port: 6_881,
///         }),
///     },
/// })?;
/// let pex_unique = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form: raw_form,
///     view: CandidatePeerView {
///         source_id: DiscoverySourceId::Pex,
///         object_root,
///         endpoint: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [8, 8, 8, 8],
///             port: 6_881,
///         }),
///     },
/// })?;
/// let dht_batch = DiscoveryMemberCandidateBatch::from_single_candidate(
///     SingleDiscoveryMemberCandidateBatchParams {
///         source: DiscoveryIdentifier::Dht,
///         candidate: dht_first,
///     },
/// );
/// let pex_batch = DiscoveryMemberCandidateBatch::try_new(
///     DiscoveryMemberCandidateBatchConstructorParams {
///         output_form: DiscoveryMemberOutputForm::ObservedUnfiltered {
///             source: DiscoveryIdentifier::Pex,
///             scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///             codec_kind: SwarmCodecKind::FieldFrame,
///         },
///         candidates: vec![pex_duplicate, pex_unique],
///     },
/// )?;
///
/// // Act
/// let outcome = admit_peers(
///     &AdmitPeersDeps,
///     AdmitPeersParams {
///         stage_plan,
///         expected_member_forms: BTreeMap::new(),
///     },
///     AdmitPeersPayload {
///         query,
///         existing_peer_set: None,
///         batches: vec![dht_batch, pex_batch],
///     },
/// )?;
/// let stage_form = outcome.candidate_peer_set.output_form().candidate_peer_form();
/// let first_decoded = outcome.candidate_peer_set.candidates()[0]
///     .decode_receipt(DecodeCandidatePeerParams { accepted_form: stage_form })?;
/// let second_decoded = outcome.candidate_peer_set.candidates()[1]
///     .decode_receipt(DecodeCandidatePeerParams { accepted_form: stage_form })?;
///
/// // Assert
/// assert_eq!(outcome.expected_object_root, object_root);
/// assert_eq!(outcome.newly_admitted_count, 2);
/// assert_eq!(outcome.duplicate_count, 1);
/// assert_eq!(outcome.capacity_dropped_count, 0);
/// assert_eq!(outcome.candidate_peer_set.candidates().len(), 2);
/// assert_eq!(
///     outcome.candidate_peer_set.contributing_sources(),
///     &BTreeSet::from([DiscoveryIdentifier::Dht, DiscoveryIdentifier::Pex])
/// );
/// assert_eq!(
///     (first_decoded.view.source_id, first_decoded.view.endpoint),
///     (
///         DiscoverySourceId::Dht,
///         CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [1, 1, 1, 1],
///             port: 6_881,
///         }),
///     )
/// );
/// assert_eq!(
///     (second_decoded.view.source_id, second_decoded.view.endpoint),
///     (
///         DiscoverySourceId::Pex,
///         CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///             octets: [8, 8, 8, 8],
///             port: 6_881,
///         }),
///     )
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitPeersSuccessReturn {
    /// Stage-admitted [`DiscoveryCandidatePeerSet`] encoded under the stage's admitted `CandidatePeerForm`.
    pub candidate_peer_set: DiscoveryCandidatePeerSet,
    /// Authenticated `64`-byte swarm-object [`MerkleRoot`] verified across all locators in `payload.query`.
    pub expected_object_root: MerkleRoot,
    /// Count of distinct newly admitted `CandidatePeerProduct`s appended from `payload.batches`.
    pub newly_admitted_count: usize,
    /// Count of valid duplicate candidate observations suppressed by first-arrival deduplication.
    pub duplicate_count: usize,
    /// Count of valid unique candidate observations omitted after reaching `max_aggregated_candidates`.
    pub capacity_dropped_count: usize,
}
