//! Public constants, closed domain/member/policy/slot/posture identifiers, closed bounded form descriptors, static member declarations, stage plan parameters, boundary query/batch/set value objects, return type aliases, and typed error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerForm, CandidatePeerPolicy, CandidatePeerProduct,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorProduct, SwarmLocatorScope,
};

/// Minimum required transport-independent [`SwarmLocatorProduct`] count per [`DiscoveryLocatorQuery`] (`1`).
pub const MIN_DISCOVERY_LOCATORS_PER_QUERY: usize = 1;

/// Maximum multi-homed [`SwarmLocatorProduct`] count per [`DiscoveryLocatorQuery`] (`16`).
pub const MAX_DISCOVERY_LOCATORS_PER_QUERY: usize = 16;

/// Maximum distinct [`DiscoveryLocatorQueryForm`] entries in a member's accepted-form set (`24`, matching `SwarmLocatorForm::ALL`).
pub const MAX_ACCEPTED_LOCATOR_FORMS_PER_MEMBER: usize = 24;

/// Minimum non-empty configured discovery source count per [`DiscoveryStagePlanParams`] (`1`).
pub const MIN_CONFIGURED_DISCOVERY_SOURCES: usize = 1;

/// Maximum distinct configured discovery source count per [`DiscoveryStagePlanParams`] (`5`, matching `DiscoveryIdentifier::ALL`).
pub const MAX_CONFIGURED_DISCOVERY_SOURCES: usize = 5;

/// Minimum per-source candidate-peer intake ceiling (`1`).
pub const MIN_CANDIDATES_PER_SOURCE_LIMIT: usize = 1;

/// Maximum outside-fed per-source candidate-peer batch ceiling prior to bogon filtering (`256`).
pub const MAX_CANDIDATES_PER_SOURCE_LIMIT: usize = 256;

/// Maximum deduplicated multi-source candidate-peer union ceiling (`1_280`, `5 * 256`).
pub const MAX_AGGREGATED_CANDIDATE_PEERS: usize = 1_280;

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryDeclarationDomain {
    Domain,
    MemberIdentifier,
    AdmittedPeerPolicy,
    InputSlot,
    OutputSlot,
    EffectPosture,
    CrashRepetition,
}

/// Two-arm boundary admission return type for [`DiscoveryDeclarationDomain`].
pub type DiscoveryDeclarationDomainAdmissionReturn =
    Result<DiscoveryDeclarationDomain, DiscoveryDeclarationError>;

/// Closed non-authoritative discovery member identifier (`SW-02`, `BS16`) over real declared adapters only.
///
/// # Examples
///
/// ```
/// // Covers: SW-02, BS16, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISCOVERY-SOURCE-ID-BIJECTION
/// // Contract: DiscoveryIdentifier maps each declared source to a canonical spelling, nonzero wire code, and bijective DiscoverySourceId tag.
/// // Arrange: DiscoveryIdentifier::SeederMap.
/// // Act: inspect name(), wire_code(), source_id(), and round-trip through try_from_name, try_from_wire_code, and from_source_id.
/// // Assert: spelling is "seeder_map", wire code is 5_u8, source_id is DiscoverySourceId::SeederMap, and all three admissions return DiscoveryIdentifier::SeederMap.
/// use discovery_port::declaration::{DiscoveryDeclarationError, DiscoveryIdentifier};
/// use protocol_products::swarm_locators::DiscoverySourceId;
///
/// // Arrange
/// let member = DiscoveryIdentifier::SeederMap;
///
/// // Act
/// let spelling = member.name();
/// let code = member.wire_code();
/// let shared_source = member.source_id();
/// let by_name = DiscoveryIdentifier::try_from_name(spelling)?;
/// let by_code = DiscoveryIdentifier::try_from_wire_code(code)?;
/// let by_source = DiscoveryIdentifier::from_source_id(shared_source);
///
/// // Assert
/// assert_eq!(spelling, "seeder_map");
/// assert_eq!(code, 5_u8);
/// assert_eq!(shared_source, DiscoverySourceId::SeederMap);
/// assert_eq!(by_name, DiscoveryIdentifier::SeederMap);
/// assert_eq!(by_code, DiscoveryIdentifier::SeederMap);
/// assert_eq!(by_source, DiscoveryIdentifier::SeederMap);
/// # Ok::<(), DiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryIdentifier {
    Local,
    Dht,
    Pex,
    Tracker,
    SeederMap,
}

/// Two-arm boundary admission return type for [`DiscoveryIdentifier`].
pub type DiscoveryIdentifierAdmissionReturn =
    Result<DiscoveryIdentifier, DiscoveryDeclarationError>;

/// Closed stage-admitted peer-endpoint reachability policy excluding raw `ObservedUnfiltered` observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryAdmittedPeerPolicy {
    LocalNetwork,
    GlobalUnicast,
}

/// Two-arm boundary admission return type for [`DiscoveryAdmittedPeerPolicy`].
pub type DiscoveryAdmittedPeerPolicyAdmissionReturn =
    Result<DiscoveryAdmittedPeerPolicy, DiscoveryDeclarationError>;

/// Closed input-slot identifier for `discovery-port` stage invocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryInputSlot {
    LocatorQuery,
}

/// Two-arm boundary admission return type for [`DiscoveryInputSlot`].
pub type DiscoveryInputSlotAdmissionReturn = Result<DiscoveryInputSlot, DiscoveryDeclarationError>;

/// Closed output-slot identifier for `discovery-port` stage invocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryOutputSlot {
    CandidatePeerSet,
}

/// Two-arm boundary admission return type for [`DiscoveryOutputSlot`].
pub type DiscoveryOutputSlotAdmissionReturn =
    Result<DiscoveryOutputSlot, DiscoveryDeclarationError>;

/// Closed effect-posture identifier declaring read-only, non-irreversible discovery query execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryEffectPosture {
    ReadOnlyNonIrreversible,
}

/// Two-arm boundary admission return type for [`DiscoveryEffectPosture`].
pub type DiscoveryEffectPostureAdmissionReturn =
    Result<DiscoveryEffectPosture, DiscoveryDeclarationError>;

/// Closed crash-repetition posture identifier declaring safe idempotent retry under [`StageIdempotencyKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryCrashRepetition {
    SafeIdempotentRetry,
}

/// Two-arm boundary admission return type for [`DiscoveryCrashRepetition`].
pub type DiscoveryCrashRepetitionAdmissionReturn =
    Result<DiscoveryCrashRepetition, DiscoveryDeclarationError>;

/// Closed bounded locator-query input form descriptor (`24` variants in bijection with [`SwarmLocatorForm`], `BS20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryLocatorQueryForm {
    RootOnly {
        locator_kind: SwarmLocatorKind,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    },
    DeploymentCiphertext {
        locator_kind: SwarmLocatorKind,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    DeploymentSidecar {
        locator_kind: SwarmLocatorKind,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
        deployment_id_form: DeploymentIdFormDescriptor,
        parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    },
}

/// Closed bounded per-member candidate-batch output form descriptor (`60` variants, inheriting `scheme_id` from [`DiscoveryInputSlot::LocatorQuery`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryMemberOutputForm {
    ObservedUnfiltered {
        source: DiscoveryIdentifier,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    },
    LocalNetwork {
        source: DiscoveryIdentifier,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    },
    GlobalUnicast {
        source: DiscoveryIdentifier,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    },
}

/// Closed bounded stage-admitted candidate-peer-set output form descriptor (`8` variants, inheriting `scheme_id` from [`DiscoveryInputSlot::LocatorQuery`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryCandidatePeerSetForm {
    LocalNetwork {
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    },
    GlobalUnicast {
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    },
}

/// Constructor parameters for [`SeederMapInnerChainReadExpectation::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapInnerChainReadExpectationConstructorParams {
    pub deployment_id_form: DeploymentIdFormDescriptor,
    pub minimum_settlement_tier: SettlementTierIdentifier,
    pub expected_chain_locator_forms: BTreeSet<SwarmLocatorForm>,
    pub supported_endpoint_kinds: BTreeSet<CandidatePeerEndpointKind>,
}

/// Two-arm return type for [`SeederMapInnerChainReadExpectation::try_new`].
pub type SeederMapInnerChainReadExpectationTryNewReturn =
    Result<SeederMapInnerChainReadExpectation, DiscoveryDeclarationError>;

/// Validated Layer-2 `seeder_map` (`BS16`, `BS20`) read-only `Deployment.locators` inner form expectation.
///
/// # Examples
///
/// ```
/// // Covers: BS16, BS20, BRANCH-SEEDER-MAP-CHAIN-READ-VALID, BRANCH-SEEDER-MAP-CHAIN-READ-ROOT-ONLY-LOCATOR
/// // Contract: SeederMapInnerChainReadExpectation admits deployment-scoped chain locators with OverlayRelay support and refuses RootOnly locators.
/// // Arrange: one deployment-scoped BitTorrentV1DeploymentCiphertext locator set with OverlayRelay, and one RootOnly locator set.
/// // Act: call SeederMapInnerChainReadExpectation::try_new on both parameter sets.
/// // Assert: the deployment-scoped expectation succeeds with Soft tier and OverlayRelay, while the RootOnly expectation fails with RootOnlyLocatorInChainDeploymentExpectation.
/// use std::collections::BTreeSet;
/// use discovery_port::declaration::{
///     DiscoveryDeclarationError, SeederMapInnerChainReadExpectation,
///     SeederMapInnerChainReadExpectationConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::{
///     CandidatePeerEndpointKind, SwarmCodecKind, SwarmLocatorForm,
/// };
///
/// // Arrange
/// let deployment_form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let root_only_form = SwarmLocatorForm::BitTorrentV1RootOnly {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
///
/// // Act
/// let admitted = SeederMapInnerChainReadExpectation::try_new(
///     SeederMapInnerChainReadExpectationConstructorParams {
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         expected_chain_locator_forms: BTreeSet::from([deployment_form]),
///         supported_endpoint_kinds: BTreeSet::from([CandidatePeerEndpointKind::OverlayRelay]),
///     },
/// )?;
/// let refused = SeederMapInnerChainReadExpectation::try_new(
///     SeederMapInnerChainReadExpectationConstructorParams {
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         expected_chain_locator_forms: BTreeSet::from([root_only_form]),
///         supported_endpoint_kinds: BTreeSet::from([CandidatePeerEndpointKind::OverlayRelay]),
///     },
/// );
///
/// // Assert
/// assert_eq!(admitted.minimum_settlement_tier(), SettlementTierIdentifier::Soft);
/// assert!(admitted
///     .supported_endpoint_kinds()
///     .contains(&CandidatePeerEndpointKind::OverlayRelay));
/// assert_eq!(
///     refused,
///     Err(DiscoveryDeclarationError::RootOnlyLocatorInChainDeploymentExpectation {
///         offending_form: root_only_form,
///     })
/// );
/// # Ok::<(), DiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapInnerChainReadExpectation {
    pub(super) deployment_id_form: DeploymentIdFormDescriptor,
    pub(super) minimum_settlement_tier: SettlementTierIdentifier,
    pub(super) expected_chain_locator_forms: BTreeSet<SwarmLocatorForm>,
    pub(super) supported_endpoint_kinds: BTreeSet<CandidatePeerEndpointKind>,
}

/// Closed inner-service expectation carried by [`DiscoveryDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryInnerServiceExpectation {
    None,
    SeederMapChainLocators(SeederMapInnerChainReadExpectation),
}

/// Constructor parameters for [`DiscoveryDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryDeclarationConstructorParams {
    pub identifier: DiscoveryIdentifier,
    pub accepted_query_forms: BTreeSet<DiscoveryLocatorQueryForm>,
    pub emission_policy: CandidatePeerPolicy,
    pub supported_output_codecs: BTreeSet<SwarmCodecKind>,
    pub max_candidates_per_query: usize,
    pub inner_service_expectation: DiscoveryInnerServiceExpectation,
    pub effect_posture: DiscoveryEffectPosture,
    pub crash_repetition: DiscoveryCrashRepetition,
    pub can_raise_post_admission_failure: bool,
}

/// Two-arm return type for [`DiscoveryDeclaration::try_new`].
pub type DiscoveryDeclarationTryNewReturn = Result<DiscoveryDeclaration, DiscoveryDeclarationError>;

/// Parameters consumed by [`DiscoveryDeclaration::compute_member_output_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComputeMemberOutputFormParams {
    pub query_form: DiscoveryLocatorQueryForm,
    pub output_codec_kind: SwarmCodecKind,
}

/// Validated static member declaration for a `discovery-port` adapter.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryDeclaration {
    pub(super) identifier: DiscoveryIdentifier,
    pub(super) accepted_query_forms: BTreeSet<DiscoveryLocatorQueryForm>,
    pub(super) emission_policy: CandidatePeerPolicy,
    pub(super) supported_output_codecs: BTreeSet<SwarmCodecKind>,
    pub(super) max_candidates_per_query: usize,
    pub(super) inner_service_expectation: DiscoveryInnerServiceExpectation,
    pub(super) effect_posture: DiscoveryEffectPosture,
    pub(super) crash_repetition: DiscoveryCrashRepetition,
    pub(super) can_raise_post_admission_failure: bool,
}

/// Constructor parameters for [`DiscoveryStagePlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryStagePlanParamsConstructorParams {
    pub configured_sources: BTreeSet<DiscoveryIdentifier>,
    pub admitted_peer_policy: DiscoveryAdmittedPeerPolicy,
    pub output_codec_kind: SwarmCodecKind,
    pub max_candidates_per_source: usize,
    pub max_aggregated_candidates: usize,
    pub minimum_seeder_map_settlement_tier: SettlementTierIdentifier,
}

/// Two-arm return type for [`DiscoveryStagePlanParams::try_new`].
pub type DiscoveryStagePlanParamsTryNewReturn =
    Result<DiscoveryStagePlanParams, DiscoveryDeclarationError>;

/// Validated stage plan parameters configuring non-authoritative multi-source discovery (`SW-02`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02, BS20, BRANCH-STAGE-PLAN-VALID-AND-OUTPUT-FORM, BRANCH-CANDIDATE-SET-FORM-INHERITANCE-AND-PROJECTIONS
/// // Contract: DiscoveryStagePlanParams validates multi-source ceilings and inherits CommitmentSchemeId from DiscoveryInputSlot::LocatorQuery.
/// // Arrange: configured Dht and SeederMap sources under GlobalUnicast policy, EvmAbi output codec, and a Blake3Bao1k DiscoveryLocatorQueryForm.
/// // Act: construct DiscoveryStagePlanParams via try_new, query includes_source, and compute_stage_output_form.
/// // Assert: Dht is included, Local is excluded, and the stage output form is GlobalUnicast with Blake3Bao1k and EvmAbi inherited from LocatorQuery.
/// use std::collections::BTreeSet;
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryDeclarationError,
///     DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQueryForm,
///     DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
///
/// // Arrange
/// let query_form = DiscoveryLocatorQueryForm::RootOnly {
///     locator_kind: SwarmLocatorKind::MerkleStreamNative,
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
///
/// // Act
/// let stage_plan = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([
///             DiscoveryIdentifier::Dht,
///             DiscoveryIdentifier::SeederMap,
///         ]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::EvmAbi,
///         max_candidates_per_source: 128,
///         max_aggregated_candidates: 512,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Hard,
///     },
/// )?;
/// let output_form = stage_plan.compute_stage_output_form(query_form);
///
/// // Assert
/// assert!(stage_plan.includes_source(DiscoveryIdentifier::Dht));
/// assert!(!stage_plan.includes_source(DiscoveryIdentifier::Local));
/// assert_eq!(
///     output_form,
///     DiscoveryCandidatePeerSetForm::GlobalUnicast {
///         scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     }
/// );
/// assert_eq!(output_form.inherited_scheme_slot(), DiscoveryInputSlot::LocatorQuery);
/// # Ok::<(), DiscoveryDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryStagePlanParams {
    pub(super) configured_sources: BTreeSet<DiscoveryIdentifier>,
    pub(super) admitted_peer_policy: DiscoveryAdmittedPeerPolicy,
    pub(super) output_codec_kind: SwarmCodecKind,
    pub(super) max_candidates_per_source: usize,
    pub(super) max_aggregated_candidates: usize,
    pub(super) minimum_seeder_map_settlement_tier: SettlementTierIdentifier,
}

/// Constructor parameters for [`DiscoveryLocatorQuery::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryLocatorQueryConstructorParams {
    pub query_form: DiscoveryLocatorQueryForm,
    pub locators: Vec<SwarmLocatorProduct>,
}

/// Two-arm return type for [`DiscoveryLocatorQuery::try_new`].
pub type DiscoveryLocatorQueryTryNewReturn =
    Result<DiscoveryLocatorQuery, DiscoveryDeclarationError>;

/// Validated multi-homed locator query (`1..=MAX_DISCOVERY_LOCATORS_PER_QUERY`) entering `discovery-port`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryLocatorQuery {
    pub(super) query_form: DiscoveryLocatorQueryForm,
    pub(super) locators: Vec<SwarmLocatorProduct>,
}

/// Closed invocation envelope distinguishing fresh locator queries from key-only stage resumes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiscoveryInvocationEnvelope {
    Fresh(DiscoveryLocatorQuery),
    ResumeByKey,
}

/// Family-call and port invocation payload pairing [`StageIdempotencyKey`] with [`DiscoveryInvocationEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryInvocationPayload {
    pub idempotency_key: StageIdempotencyKey,
    pub envelope: DiscoveryInvocationEnvelope,
}

/// Constructor parameters for [`DiscoveryMemberCandidateBatch::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryMemberCandidateBatchConstructorParams {
    pub output_form: DiscoveryMemberOutputForm,
    pub candidates: Vec<CandidatePeerProduct>,
}

/// Two-arm return type for [`DiscoveryMemberCandidateBatch::try_new`].
pub type DiscoveryMemberCandidateBatchTryNewReturn =
    Result<DiscoveryMemberCandidateBatch, DiscoveryDeclarationError>;

/// Validated per-member source-tagged candidate peer batch (`0..=MAX_CANDIDATES_PER_SOURCE_LIMIT`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryMemberCandidateBatch {
    pub(super) output_form: DiscoveryMemberOutputForm,
    pub(super) candidates: Vec<CandidatePeerProduct>,
}

/// Constructor parameters for [`DiscoveryCandidatePeerSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryCandidatePeerSetConstructorParams {
    pub output_form: DiscoveryCandidatePeerSetForm,
    pub contributing_sources: BTreeSet<DiscoveryIdentifier>,
    pub candidates: Vec<CandidatePeerProduct>,
}

/// Two-arm return type for [`DiscoveryCandidatePeerSet::try_new`].
pub type DiscoveryCandidatePeerSetTryNewReturn =
    Result<DiscoveryCandidatePeerSet, DiscoveryDeclarationError>;

/// Validated stage-admitted multi-source candidate peer set (`0..=MAX_AGGREGATED_CANDIDATE_PEERS`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryCandidatePeerSet {
    pub(super) output_form: DiscoveryCandidatePeerSetForm,
    pub(super) contributing_sources: BTreeSet<DiscoveryIdentifier>,
    pub(super) candidates: Vec<CandidatePeerProduct>,
}

/// Uniquely owned thread-safe error surfaced by [`super`] identifier, form, declaration, plan, query, batch, and candidate-set constructors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryDeclarationError {
    UnknownIdentifierName {
        domain: DiscoveryDeclarationDomain,
        unrecognized_name: String,
    },
    UnknownWireCode {
        domain: DiscoveryDeclarationDomain,
        wire_code: u8,
    },
    EmptyExpectedChainLocatorForms,
    RootOnlyLocatorInChainDeploymentExpectation {
        offending_form: SwarmLocatorForm,
    },
    EmptySupportedEndpointKinds,
    MissingOverlayRelaySupportOnSeederMap,
    EmptyAcceptedQueryForms,
    EmptySupportedOutputCodecs,
    CandidateLimitOutOfBounds {
        actual_limit: usize,
        min_limit: usize,
        max_limit: usize,
    },
    UnexpectedInnerServiceOnNonSeederMap {
        member: DiscoveryIdentifier,
    },
    MissingSeederMapInnerChainExpectation,
    PostAdmissionFailureFlagDisabled {
        member: DiscoveryIdentifier,
    },
    EmptyConfiguredSources,
    AggregatedCandidateLimitOutOfBounds {
        actual_limit: usize,
        min_limit: usize,
        max_limit: usize,
    },
    EmptyQueryLocators,
    TooManyQueryLocators {
        actual_count: usize,
        max_count: usize,
    },
    PrimaryQueryLocatorFormMismatch {
        expected_form: SwarmLocatorForm,
        actual_form: SwarmLocatorForm,
    },
    SecondaryQueryLocatorScopeOrSchemeMismatch {
        expected_scope: SwarmLocatorScope,
        expected_scheme_id: CommitmentSchemeId,
        actual_form: SwarmLocatorForm,
    },
    MemberBatchExceedsSourceLimit {
        actual_count: usize,
        max_count: usize,
    },
    MemberCandidateFormMismatch {
        expected_form: CandidatePeerForm,
        actual_form: CandidatePeerForm,
    },
    AggregatedCandidateCountExceedsMaximum {
        actual_count: usize,
        max_count: usize,
    },
    AggregatedCandidateFormMismatch {
        expected_form: CandidatePeerForm,
        actual_form: CandidatePeerForm,
    },
}
