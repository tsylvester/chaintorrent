//! Public constants, closed domain/member/policy/slot/posture identifiers, closed bounded form descriptors, static member declarations, stage plan parameters, boundary query/batch/set value objects, return type aliases, and typed error surface for [`super`].

use std::num::NonZeroU8;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

pub use super::interface_boundary::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetConstructorParams,
    DiscoveryCandidatePeerSetTryNewReturn, DiscoveryDeclarationError, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams,
    DiscoveryLocatorQueryTryNewReturn, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberCandidateBatchTryNewReturn,
    EmptyDiscoveryCandidatePeerSetParams, EmptyDiscoveryMemberCandidateBatchParams,
    SingleDiscoveryLocatorQueryParams, SingleDiscoveryMemberCandidateBatchParams,
};
pub use super::interface_declarations::{
    ComputeMemberOutputFormParams, DiscoveryDeclaration, DiscoveryDeclarationConstructorParams,
    DiscoveryDeclarationSpecParams, DiscoveryDeclarationTryNewReturn, DiscoveryDeclaredMember,
    DiscoveryInnerServiceExpectation, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, DiscoveryStagePlanParamsTryNewReturn,
    DiscoveryStagePlanSpecParams, SeederMapInnerChainReadExpectation,
    SeederMapInnerChainReadExpectationConstructorParams,
    SeederMapInnerChainReadExpectationSpecParams, SeederMapInnerChainReadExpectationTryNewReturn,
    SingleSourceDiscoveryStagePlanParams,
};

/// Minimum required transport-independent [`SwarmLocatorProduct`](protocol_products::swarm_locators::SwarmLocatorProduct) count per [`DiscoveryLocatorQuery`] (`1`).
pub const MIN_DISCOVERY_LOCATORS_PER_QUERY: usize = 1;

/// Maximum multi-homed [`SwarmLocatorProduct`](protocol_products::swarm_locators::SwarmLocatorProduct) count per [`DiscoveryLocatorQuery`] (`16`).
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

/// Constructor parameters for [`DiscoveryPerSourceCandidateLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPerSourceCandidateLimitConstructorParams {
    pub limit: usize,
}

/// Two-arm return type for [`DiscoveryPerSourceCandidateLimit::try_new`].
pub type DiscoveryPerSourceCandidateLimitTryNewReturn =
    Result<DiscoveryPerSourceCandidateLimit, DiscoveryDeclarationError>;

/// Infallible `NonZeroU8` widening parameters for [`DiscoveryPerSourceCandidateLimit::from_non_zero_u8`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroU8PerSourceCandidateLimitParams {
    pub limit: NonZeroU8,
}

/// Validated per-source candidate-peer intake ceiling bounded to `1..=256` (`SW-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-CANDIDATE-LIMIT-VALID-AND-INFALLIBLE
/// // Contract: DiscoveryPerSourceCandidateLimit and DiscoveryAggregatedCandidateLimit widen NonZeroU8 and per-source bounds infallibly with exact get() projections.
/// // Arrange: NonZeroU8::MAX (255) and DiscoveryPerSourceCandidateLimit::MAX (256).
/// // Act: construct per-source and aggregated limits via from_non_zero_u8 and from_per_source_limit and read get().
/// // Assert: per-source get() equals 255, aggregated from per-source MAX equals 256, and DiscoveryAggregatedCandidateLimit::MAX.get() equals 1280.
/// use std::num::NonZeroU8;
/// use discovery_port::declaration::{
///     DiscoveryAggregatedCandidateLimit, DiscoveryPerSourceCandidateLimit,
///     NonZeroU8PerSourceCandidateLimitParams, PerSourceAggregatedCandidateLimitParams,
/// };
///
/// // Arrange
/// let nz_max = NonZeroU8::MAX;
///
/// // Act
/// let per_source = DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
///     NonZeroU8PerSourceCandidateLimitParams { limit: nz_max },
/// );
/// let widened_agg = DiscoveryAggregatedCandidateLimit::from_per_source_limit(
///     PerSourceAggregatedCandidateLimitParams {
///         per_source_limit: DiscoveryPerSourceCandidateLimit::MAX,
///     },
/// );
///
/// // Assert
/// assert_eq!(per_source.get(), 255);
/// assert_eq!(widened_agg.get(), 256);
/// assert_eq!(DiscoveryAggregatedCandidateLimit::MAX.get(), 1_280);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryPerSourceCandidateLimit {
    pub(super) limit: usize,
}

/// Constructor parameters for [`DiscoveryAggregatedCandidateLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryAggregatedCandidateLimitConstructorParams {
    pub limit: usize,
}

/// Two-arm return type for [`DiscoveryAggregatedCandidateLimit::try_new`].
pub type DiscoveryAggregatedCandidateLimitTryNewReturn =
    Result<DiscoveryAggregatedCandidateLimit, DiscoveryDeclarationError>;

/// Infallible per-source widening parameters for [`DiscoveryAggregatedCandidateLimit::from_per_source_limit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PerSourceAggregatedCandidateLimitParams {
    pub per_source_limit: DiscoveryPerSourceCandidateLimit,
}

/// Infallible `NonZeroU8` widening parameters for [`DiscoveryAggregatedCandidateLimit::from_non_zero_u8`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroU8AggregatedCandidateLimitParams {
    pub limit: NonZeroU8,
}

/// Validated multi-source candidate-peer union ceiling bounded to `1..=1_280` (`SW-02@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryAggregatedCandidateLimit {
    pub(super) limit: usize,
}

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

/// Closed non-authoritative discovery member identifier (`SW-02@v2`, `BS16@v2`) over real declared adapters only.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BS16@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISCOVERY-SOURCE-ID-BIJECTION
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

/// Closed crash-repetition posture identifier declaring safe idempotent retry under [`StageIdempotencyKey`](boundary_wrappers::idempotency_primitives::StageIdempotencyKey).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryCrashRepetition {
    SafeIdempotentRetry,
}

/// Two-arm boundary admission return type for [`DiscoveryCrashRepetition`].
pub type DiscoveryCrashRepetitionAdmissionReturn =
    Result<DiscoveryCrashRepetition, DiscoveryDeclarationError>;

/// Closed deployment-scoped locator form descriptor (`16` variants excluding `RootOnly` by type, `BS16@v2`, `BS20@v2`).
///
/// # Examples
///
/// ```
/// // Covers: BS16@v2, BS20@v2, BRANCH-DEPLOYMENT-SCOPED-LOCATOR-FORM-BIJECTION-AND-NARROWING
/// // Contract: DeploymentScopedLocatorForm::narrow_swarm_locator_form partitions SwarmLocatorForm into RootOnly and DeploymentScoped variants and round-trips deployment-scoped forms.
/// // Arrange: one BitTorrentV1RootOnly SwarmLocatorForm and one MerkleStreamDeploymentSidecar SwarmLocatorForm.
/// // Act: narrow both via narrow_swarm_locator_form and project the narrowed deployment form back to SwarmLocatorForm and DiscoveryLocatorQueryForm.
/// // Assert: root-only narrows to SwarmLocatorFormNarrowing::RootOnly, while deployment-sidecar narrows to DeploymentScoped and round-trips identically.
/// use discovery_port::declaration::{
///     DeploymentScopedLocatorForm, DiscoveryLocatorQueryForm, SwarmLocatorFormNarrowing,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};
///
/// // Arrange
/// let root_form = SwarmLocatorForm::BitTorrentV1RootOnly {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let sidecar_form = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     codec_kind: SwarmCodecKind::EvmAbi,
/// };
///
/// // Act
/// let root_narrowed = DeploymentScopedLocatorForm::narrow_swarm_locator_form(root_form);
/// let sidecar_narrowed = DeploymentScopedLocatorForm::narrow_swarm_locator_form(sidecar_form);
///
/// // Assert
/// assert_eq!(root_narrowed, SwarmLocatorFormNarrowing::RootOnly(root_form));
/// assert!(matches!(
///     sidecar_narrowed,
///     SwarmLocatorFormNarrowing::DeploymentScoped(scoped)
///         if scoped.to_swarm_locator_form() == sidecar_form
///             && scoped.to_discovery_query_form()
///                 == DiscoveryLocatorQueryForm::from_swarm_locator_form(sidecar_form)
/// ));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentScopedLocatorForm {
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

/// Closed consuming sum returned by [`DeploymentScopedLocatorForm::narrow_swarm_locator_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmLocatorFormNarrowing {
    RootOnly(SwarmLocatorForm),
    DeploymentScoped(DeploymentScopedLocatorForm),
}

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
