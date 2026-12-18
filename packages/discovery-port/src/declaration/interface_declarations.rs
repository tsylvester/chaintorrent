//! Layer-2 `seeder_map` (`BS16@v2`, `BS20@v2`) inner chain-read expectation, static member declaration, and stage plan parameter types for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm,
};

use super::interface::{
    DeploymentScopedLocatorForm, DiscoveryAdmittedPeerPolicy, DiscoveryAggregatedCandidateLimit,
    DiscoveryCrashRepetition, DiscoveryDeclarationError, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryLocatorQueryForm, DiscoveryPerSourceCandidateLimit,
};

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

/// Infallible typed specification parameters for [`SeederMapInnerChainReadExpectation::from_spec`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapInnerChainReadExpectationSpecParams {
    pub deployment_id_form: DeploymentIdFormDescriptor,
    pub minimum_settlement_tier: SettlementTierIdentifier,
    pub primary_chain_locator_form: DeploymentScopedLocatorForm,
    pub additional_chain_locator_forms: BTreeSet<DeploymentScopedLocatorForm>,
    pub additional_endpoint_kinds: BTreeSet<CandidatePeerEndpointKind>,
}

/// Validated Layer-2 `seeder_map` (`BS16@v2`, `BS20@v2`) read-only `Deployment.locators` inner form expectation.
///
/// # Examples
///
/// ```
/// // Covers: BS16@v2, BS20@v2, BRANCH-SEEDER-MAP-CHAIN-READ-VALID, BRANCH-SEEDER-MAP-CHAIN-READ-ROOT-ONLY-LOCATOR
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

/// Closed declared member sum pairing `SeederMap` directly with [`SeederMapInnerChainReadExpectation`] for [`DiscoveryDeclaration::from_spec`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryDeclaredMember {
    Local,
    Dht,
    Pex,
    Tracker,
    SeederMap(SeederMapInnerChainReadExpectation),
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

/// Infallible typed specification parameters for [`DiscoveryDeclaration::from_spec`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryDeclarationSpecParams {
    pub member: DiscoveryDeclaredMember,
    pub primary_accepted_query_form: DiscoveryLocatorQueryForm,
    pub additional_accepted_query_forms: BTreeSet<DiscoveryLocatorQueryForm>,
    pub emission_policy: CandidatePeerPolicy,
    pub primary_output_codec: SwarmCodecKind,
    pub additional_output_codecs: BTreeSet<SwarmCodecKind>,
    pub max_candidates_per_query: DiscoveryPerSourceCandidateLimit,
    pub effect_posture: DiscoveryEffectPosture,
    pub crash_repetition: DiscoveryCrashRepetition,
}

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

/// Infallible typed specification parameters for [`DiscoveryStagePlanParams::from_spec`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryStagePlanSpecParams {
    pub primary_source: DiscoveryIdentifier,
    pub additional_sources: BTreeSet<DiscoveryIdentifier>,
    pub admitted_peer_policy: DiscoveryAdmittedPeerPolicy,
    pub output_codec_kind: SwarmCodecKind,
    pub max_candidates_per_source: DiscoveryPerSourceCandidateLimit,
    pub max_aggregated_candidates: DiscoveryAggregatedCandidateLimit,
    pub minimum_seeder_map_settlement_tier: SettlementTierIdentifier,
}

/// Infallible single-source narrowing parameters for [`DiscoveryStagePlanParams::from_single_source_of_plan`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSourceDiscoveryStagePlanParams {
    pub base_plan: DiscoveryStagePlanParams,
    pub selected_source: DiscoveryIdentifier,
}

/// Validated stage plan parameters configuring non-authoritative multi-source discovery (`SW-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BS20@v2, BRANCH-STAGE-PLAN-VALID-AND-OUTPUT-FORM, BRANCH-CANDIDATE-SET-FORM-INHERITANCE-AND-PROJECTIONS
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
