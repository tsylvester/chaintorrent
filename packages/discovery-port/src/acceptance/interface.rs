//! Public acceptance parameter, payload, evaluation-mode, pre-decode receipt-descriptor, accepted-form, function-signature, and composition-refusal types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorScope,
};

use crate::declaration::{
    DiscoveryCandidatePeerSetForm, DiscoveryDeclaration, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
    DiscoveryOutputSlot, DiscoveryStagePlanParams,
};

/// Fieldless dependency slot for [`super::accept_discovery`] carrying zero unused handles because acceptance is pure and deterministic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptDiscoveryDeps;

/// Direct two-arm acceptance return alias yielding computed [`DiscoveryAcceptedForms`] or [`DiscoveryCompositionRefusal`] with zero per-function return wrapper.
pub type AcceptDiscoveryReturn = Result<DiscoveryAcceptedForms, DiscoveryCompositionRefusal>;

/// Function-pointer signature for [`super::accept_discovery`].
pub type AcceptDiscoveryFn = fn(
    &AcceptDiscoveryDeps,
    AcceptDiscoveryParams,
    AcceptDiscoveryPayload,
) -> AcceptDiscoveryReturn;

pub(super) type EvaluatedDeclarationsMap = BTreeMap<DiscoveryIdentifier, DiscoveryDeclaration>;
pub(super) type ResolveDeclarationsReturn =
    Result<EvaluatedDeclarationsMap, DiscoveryCompositionRefusal>;
pub(super) type AcceptanceCheckReturn = Result<(), DiscoveryCompositionRefusal>;

/// Closed declaration evaluation scope selecting either one member declaration or the complete configured-stage declaration map.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryAcceptanceDeclarations {
    /// Evaluates one member's [`DiscoveryDeclaration`] against [`DiscoveryStagePlanParams`] for individual adapter or port-substitute receipt checks.
    SingleMember(DiscoveryDeclaration),
    /// Evaluates the complete stage declaration map in ascending [`DiscoveryIdentifier`] order, enforcing exact bijection with [`DiscoveryStagePlanParams::configured_sources`].
    ConfiguredStage(BTreeMap<DiscoveryIdentifier, DiscoveryDeclaration>),
}

/// Pre-fold chain-service `Deployment.locators` form summary (`BS16`, `BS20`) verified when an evaluated declaration carries `SeederMapChainLocators`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeederMapChainServiceForms {
    /// Declared [`DeploymentIdFormDescriptor`] emitted by the selected chain service.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Non-empty set of [`SettlementTierIdentifier`] finality tiers supported by the selected chain service.
    pub available_settlement_tiers: BTreeSet<SettlementTierIdentifier>,
    /// Non-empty deployment-scoped [`SwarmLocatorForm`] descriptors emitted by `Deployment.locators` on the selected chain service.
    pub emitted_chain_locator_forms: BTreeSet<SwarmLocatorForm>,
}

/// Fixed declaration, stage-plan, and optional pre-fold chain-service parameters for [`super::accept_discovery`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SW-02, BS16, BS20, BRANCH-ACCEPT-PRE-RUN-FOLD
/// // Contract: accept_discovery admits a multi-source ConfiguredStage with SeederMapChainServiceForms in PreRunFold mode and projects member and stage output forms.
/// // Arrange: Dht (ObservedUnfiltered, limit 64) and SeederMap (GlobalUnicastAdmitted, limit 200) configured under a LocalNetwork stage plan (per-source limit 128, EvmAbi codec) and DeploymentCiphertext Blake3Bao1k query.
/// // Act: invoke accept_discovery in DiscoveryAcceptanceMode::PreRunFold.
/// // Assert: input_slot is LocatorQuery, output_slot is CandidatePeerSet, Dht retains ObservedUnfiltered with ceiling 64, SeederMap gets GlobalUnicast with ceiling 128, and stage_output_form projects LocalNetwork with Blake3Bao1k and EvmAbi.
/// use std::collections::{BTreeMap, BTreeSet};
/// use discovery_port::acceptance::{
///     AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
///     DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, SeederMapChainServiceForms,
///     accept_discovery,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryDeclaration,
///     DiscoveryDeclarationConstructorParams, DiscoveryCrashRepetition, DiscoveryEffectPosture,
///     DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInputSlot,
///     DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm, DiscoveryOutputSlot,
///     DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
///     SeederMapInnerChainReadExpectation, SeederMapInnerChainReadExpectationConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::{
///     CandidatePeerEndpointKind, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm,
///     SwarmLocatorKind,
/// };
///
/// // Arrange
/// let query_form = DiscoveryLocatorQueryForm::DeploymentCiphertext {
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     codec_kind: SwarmCodecKind::FieldFrame,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
/// };
/// let chain_locator_form = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let dht_decl = DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
///     identifier: DiscoveryIdentifier::Dht,
///     accepted_query_forms: BTreeSet::from([query_form]),
///     emission_policy: CandidatePeerPolicy::ObservedUnfiltered,
///     supported_output_codecs: BTreeSet::from([SwarmCodecKind::EvmAbi]),
///     max_candidates_per_query: 64,
///     inner_service_expectation: DiscoveryInnerServiceExpectation::None,
///     effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///     crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
///     can_raise_post_admission_failure: true,
/// })?;
/// let seeder_expectation = SeederMapInnerChainReadExpectation::try_new(
///     SeederMapInnerChainReadExpectationConstructorParams {
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         expected_chain_locator_forms: BTreeSet::from([chain_locator_form]),
///         supported_endpoint_kinds: BTreeSet::from([CandidatePeerEndpointKind::OverlayRelay]),
///     },
/// )?;
/// let seeder_decl = DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
///     identifier: DiscoveryIdentifier::SeederMap,
///     accepted_query_forms: BTreeSet::from([query_form]),
///     emission_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
///     supported_output_codecs: BTreeSet::from([SwarmCodecKind::EvmAbi]),
///     max_candidates_per_query: 200,
///     inner_service_expectation: DiscoveryInnerServiceExpectation::SeederMapChainLocators(
///         seeder_expectation,
///     ),
///     effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
///     crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
///     can_raise_post_admission_failure: true,
/// })?;
/// let stage_plan_params = DiscoveryStagePlanParams::try_new(
///     DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([
///             DiscoveryIdentifier::Dht,
///             DiscoveryIdentifier::SeederMap,
///         ]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::LocalNetwork,
///         output_codec_kind: SwarmCodecKind::EvmAbi,
///         max_candidates_per_source: 128,
///         max_aggregated_candidates: 256,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Hard,
///     },
/// )?;
///
/// // Act
/// let accepted = accept_discovery(
///     &AcceptDiscoveryDeps,
///     AcceptDiscoveryParams {
///         declarations: DiscoveryAcceptanceDeclarations::ConfiguredStage(BTreeMap::from([
///             (DiscoveryIdentifier::Dht, dht_decl),
///             (DiscoveryIdentifier::SeederMap, seeder_decl),
///         ])),
///         stage_plan_params,
///         seeder_map_chain_service: Some(SeederMapChainServiceForms {
///             deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///             available_settlement_tiers: BTreeSet::from([SettlementTierIdentifier::Hard]),
///             emitted_chain_locator_forms: BTreeSet::from([chain_locator_form]),
///         }),
///     },
///     AcceptDiscoveryPayload {
///         query_form,
///         mode: DiscoveryAcceptanceMode::PreRunFold,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(accepted.input_slot, DiscoveryInputSlot::LocatorQuery);
/// assert_eq!(accepted.output_slot, DiscoveryOutputSlot::CandidatePeerSet);
/// assert_eq!(
///     accepted.member_output_forms.get(&DiscoveryIdentifier::Dht),
///     Some(&DiscoveryMemberOutputForm::ObservedUnfiltered {
///         source: DiscoveryIdentifier::Dht,
///         scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     })
/// );
/// assert_eq!(
///     accepted.member_output_forms.get(&DiscoveryIdentifier::SeederMap),
///     Some(&DiscoveryMemberOutputForm::GlobalUnicast {
///         source: DiscoveryIdentifier::SeederMap,
///         scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     })
/// );
/// assert_eq!(
///     accepted.effective_member_candidate_limits.get(&DiscoveryIdentifier::Dht),
///     Some(&64_usize)
/// );
/// assert_eq!(
///     accepted.effective_member_candidate_limits.get(&DiscoveryIdentifier::SeederMap),
///     Some(&128_usize)
/// );
/// assert_eq!(
///     accepted.stage_output_form,
///     DiscoveryCandidatePeerSetForm::LocalNetwork {
///         scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         codec_kind: SwarmCodecKind::EvmAbi,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptDiscoveryParams {
    /// Single-member or complete configured-stage declaration scope under evaluation.
    pub declarations: DiscoveryAcceptanceDeclarations,
    /// Admitted stage plan parameters governing configured sources, peer policy, output codec, ceilings, and settlement-tier floor.
    pub stage_plan_params: DiscoveryStagePlanParams,
    /// Optional pre-fold chain-service form summary required in [`DiscoveryAcceptanceMode::PreRunFold`] when evaluating `SeederMap`.
    pub seeder_map_chain_service: Option<SeederMapChainServiceForms>,
}

/// Pre-decode form descriptors projected from a received `DiscoveryInvocationEnvelope` prior to decoding any [`SwarmLocatorProduct`](protocol_products::swarm_locators::SwarmLocatorProduct).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryReceivedEnvelopeForms {
    /// Fresh multi-homed query envelope carrying its declared primary query form and ordered locator descriptors (`1..=16`).
    Fresh {
        /// Primary [`DiscoveryLocatorQueryForm`] declared on the received query envelope.
        declared_query_form: DiscoveryLocatorQueryForm,
        /// Ordered sequence of received [`SwarmLocatorForm`] descriptors (`[0]` primary, `[1..]` secondary priority order).
        received_locator_forms: Vec<SwarmLocatorForm>,
    },
    /// Key-only stage-resume envelope, always refused on `discovery-port` because discovery performs zero irreversible side effects.
    ResumeByKey,
}

/// Pre-decode query-receipt descriptors pairing [`IdempotencyScopeKind`] with [`DiscoveryReceivedEnvelopeForms`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryQueryReceiptDescriptors {
    /// Closed execution-scope classification projected from the received `StageIdempotencyKey`.
    pub idempotency_scope: IdempotencyScopeKind,
    /// Pre-decode invocation-envelope form descriptors.
    pub envelope_forms: DiscoveryReceivedEnvelopeForms,
}

/// Pre-decode member-batch receipt descriptors projected from a returned `DiscoveryMemberCandidateBatch` prior to `CandidatePeerProduct::decode_receipt`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryMemberBatchReceiptDescriptors {
    /// Emitting [`DiscoveryIdentifier`] attributed to the returned batch.
    pub member: DiscoveryIdentifier,
    /// Declared [`DiscoveryMemberOutputForm`] carried by the returned batch.
    pub received_output_form: DiscoveryMemberOutputForm,
    /// Observation-ordered [`CandidatePeerForm`] descriptors of the returned batch elements (`0..=effective_member_candidate_limit`).
    pub received_candidate_forms: Vec<CandidatePeerForm>,
}

/// Closed acceptance evaluation mode distinguishing pre-run DAG fold admission from pre-decode query and member-batch receipt checks.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoveryAcceptanceMode {
    /// Pre-run DAG fold admission check (`IC-05`) requiring `SeederMapChainServiceForms` whenever `SeederMap` is evaluated.
    PreRunFold,
    /// Pre-decode `DiscoveryInvocationPayload` query-receipt check before decoding any `SwarmLocatorProduct`.
    QueryReceipt(DiscoveryQueryReceiptDescriptors),
    /// Pre-decode `DiscoveryMemberCandidateBatch` receipt check before decoding any `CandidatePeerProduct`.
    MemberBatchReceipt(DiscoveryMemberBatchReceiptDescriptors),
}

/// Per-evaluation input form descriptor and evaluation mode consumed by [`super::accept_discovery`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptDiscoveryPayload {
    /// Input [`DiscoveryLocatorQueryForm`] on [`DiscoveryInputSlot::LocatorQuery`].
    pub query_form: DiscoveryLocatorQueryForm,
    /// Pre-run fold or pre-decode receipt evaluation mode.
    pub mode: DiscoveryAcceptanceMode,
}

/// Computed input, per-member, and stage-admitted output form descriptors and effective candidate ceilings returned by [`super::accept_discovery`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SW-02, BS20, BRANCH-ACCEPT-QUERY-RECEIPT, BRANCH-ACCEPT-MEMBER-BATCH-RECEIPT
/// // Contract: accept_discovery validates SingleMember pre-decode query and candidate-batch receipts before decoding any SwarmLocatorProduct or CandidatePeerProduct.
/// // Arrange: SingleMember Dht declaration (ObservedUnfiltered, limit 16) under a Dht stage plan, one multi-homed Fresh query receipt, and one ObservedUnfiltered candidate-batch receipt.
/// // Act: evaluate accept_discovery in QueryReceipt mode and MemberBatchReceipt mode.
/// // Assert: both evaluations succeed and return identical DiscoveryAcceptedForms with inherited CtMerkle512_4kV1 scheme.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use discovery_port::acceptance::{
///     AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
///     DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode,
///     DiscoveryMemberBatchReceiptDescriptors, DiscoveryQueryReceiptDescriptors,
///     DiscoveryReceivedEnvelopeForms, accept_discovery,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryCrashRepetition, DiscoveryDeclaration,
///     DiscoveryDeclarationConstructorParams, DiscoveryEffectPosture, DiscoveryIdentifier,
///     DiscoveryInnerServiceExpectation, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
///     DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::swarm_locators::{
///     CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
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
///     emission_policy: CandidatePeerPolicy::ObservedUnfiltered,
///     supported_output_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     max_candidates_per_query: 16,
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
///         max_aggregated_candidates: 32,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     },
/// )?;
/// let params = AcceptDiscoveryParams {
///     declarations: DiscoveryAcceptanceDeclarations::SingleMember(dht_decl),
///     stage_plan_params,
///     seeder_map_chain_service: None,
/// };
///
/// // Act
/// let query_accepted = accept_discovery(
///     &AcceptDiscoveryDeps,
///     params.clone(),
///     AcceptDiscoveryPayload {
///         query_form,
///         mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
///             idempotency_scope: IdempotencyScopeKind::StageExecution,
///             envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
///                 declared_query_form: query_form,
///                 received_locator_forms: vec![
///                     query_form.swarm_locator_form(),
///                     SwarmLocatorForm::MerkleStreamRootOnly {
///                         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                         codec_kind: SwarmCodecKind::EvmAbi,
///                     },
///                 ],
///             },
///         }),
///     },
/// )?;
/// let batch_accepted = accept_discovery(
///     &AcceptDiscoveryDeps,
///     params,
///     AcceptDiscoveryPayload {
///         query_form,
///         mode: DiscoveryAcceptanceMode::MemberBatchReceipt(
///             DiscoveryMemberBatchReceiptDescriptors {
///                 member: DiscoveryIdentifier::Dht,
///                 received_output_form: DiscoveryMemberOutputForm::ObservedUnfiltered {
///                     source: DiscoveryIdentifier::Dht,
///                     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                     codec_kind: SwarmCodecKind::FieldFrame,
///                 },
///                 received_candidate_forms: vec![CandidatePeerForm::ObservedUnfiltered {
///                     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                     codec_kind: SwarmCodecKind::FieldFrame,
///                 }],
///             },
///         ),
///     },
/// )?;
///
/// // Assert
/// assert_eq!(query_accepted, batch_accepted);
/// assert_eq!(query_accepted.inherited_scheme_id, CommitmentSchemeId::CtMerkle512_4kV1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryAcceptedForms {
    /// Admitted input slot ([`DiscoveryInputSlot::LocatorQuery`]).
    pub input_slot: DiscoveryInputSlot,
    /// Admitted primary [`DiscoveryLocatorQueryForm`] on [`DiscoveryInputSlot::LocatorQuery`].
    pub admitted_query_form: DiscoveryLocatorQueryForm,
    /// Inherited [`CommitmentSchemeId`] projected from `admitted_query_form.scheme_id()`.
    pub inherited_scheme_id: CommitmentSchemeId,
    /// Optional [`DeploymentIdFormDescriptor`] projected from `admitted_query_form.deployment_id_form()`.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional [`ParameterSetDigestFormDescriptor`] projected from `admitted_query_form.parameter_set_digest_form()`.
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Computed [`DiscoveryMemberOutputForm`] per evaluated member in ascending [`DiscoveryIdentifier`] order.
    pub member_output_forms: BTreeMap<DiscoveryIdentifier, DiscoveryMemberOutputForm>,
    /// Effective per-member candidate ceiling (`declaration.max_candidates_per_query().min(stage_plan_params.max_candidates_per_source())`) per evaluated member.
    pub effective_member_candidate_limits: BTreeMap<DiscoveryIdentifier, usize>,
    /// Admitted output slot ([`DiscoveryOutputSlot::CandidatePeerSet`]).
    pub output_slot: DiscoveryOutputSlot,
    /// Admitted stage [`DiscoveryCandidatePeerSetForm`] structurally excluding `CandidatePeerPolicy::ObservedUnfiltered`.
    pub stage_output_form: DiscoveryCandidatePeerSetForm,
    /// Effective stage aggregated candidate ceiling (`stage_plan_params.max_aggregated_candidates()`).
    pub effective_aggregated_candidate_limit: usize,
}

/// Uniquely owned thread-safe composition and pre-decode receipt-form refusal returned by [`super::accept_discovery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoveryCompositionRefusal {
    /// An evaluated member declaration is absent from `stage_plan_params.configured_sources()`.
    UnconfiguredMemberDeclaration {
        /// Unconfigured [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
    },
    /// A `ConfiguredStage` map entry's key differs from `declaration.identifier()`.
    DeclarationKeyIdentifierMismatch {
        /// Map key in `ConfiguredStage`.
        map_key: DiscoveryIdentifier,
        /// `declaration.identifier()` stored under `map_key`.
        declared_identifier: DiscoveryIdentifier,
    },
    /// A configured discovery source in `stage_plan_params.configured_sources()` has no declaration in `ConfiguredStage`.
    MissingConfiguredMemberDeclaration {
        /// Missing configured [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
    },
    /// `SeederMapChainServiceForms` was supplied when no evaluated declaration carries `SeederMapChainLocators`.
    UnexpectedSeederMapChainServiceWithoutSeederMapSource,
    /// `SeederMapChainServiceForms` was omitted during [`DiscoveryAcceptanceMode::PreRunFold`] when evaluating `SeederMap`.
    MissingSeederMapChainServiceForms,
    /// `SeederMapChainServiceForms::available_settlement_tiers` is empty.
    EmptyChainServiceSettlementTiers,
    /// `SeederMapChainServiceForms::emitted_chain_locator_forms` is empty.
    EmptyChainServiceLocatorForms,
    /// `SeederMapChainServiceForms::emitted_chain_locator_forms` contains a `SwarmLocatorScope::RootOnly` form.
    RootOnlyLocatorInChainServiceForms {
        /// Offending `RootOnly` [`SwarmLocatorForm`].
        offending_form: SwarmLocatorForm,
    },
    /// An evaluated member declaration does not accept `payload.query_form` on [`DiscoveryInputSlot::LocatorQuery`].
    UnacceptedLocatorQueryForm {
        /// Refusing [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Input slot ([`DiscoveryInputSlot::LocatorQuery`]).
        slot: DiscoveryInputSlot,
        /// Rejected [`DiscoveryLocatorQueryForm`].
        rejected_form: DiscoveryLocatorQueryForm,
    },
    /// An evaluated member declaration does not support `stage_plan_params.output_codec_kind()` on [`DiscoveryOutputSlot::CandidatePeerSet`].
    UnsupportedMemberOutputCodec {
        /// Refusing [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Output slot ([`DiscoveryOutputSlot::CandidatePeerSet`]).
        slot: DiscoveryOutputSlot,
        /// Unsupported [`SwarmCodecKind`].
        requested_codec: SwarmCodecKind,
    },
    /// Layer-2 `seeder_map` (`BS16`, `BS20`) was queried with a `RootOnly` locator form lacking deployment scope.
    SeederMapRequiresDeploymentScopedQuery {
        /// Offending `RootOnly` [`DiscoveryLocatorQueryForm`].
        query_form: DiscoveryLocatorQueryForm,
    },
    /// `stage_plan_params.minimum_seeder_map_settlement_tier()` lies below `SeederMap`'s declared minimum finality tier.
    SeederMapSettlementTierBelowMemberMinimum {
        /// Stage-configured minimum [`SettlementTierIdentifier`].
        stage_minimum_tier: SettlementTierIdentifier,
        /// `SeederMap` member-declared minimum [`SettlementTierIdentifier`].
        member_minimum_tier: SettlementTierIdentifier,
    },
    /// `SeederMap`'s declared `expected_chain_locator_forms` contains zero forms matching the query's `(SwarmLocatorScope, CommitmentSchemeId)`.
    SeederMapExpectationIncompatibleWithQuery {
        /// Incompatible [`DiscoveryLocatorQueryForm`].
        query_form: DiscoveryLocatorQueryForm,
    },
    /// Selected chain service does not support `stage_plan_params.minimum_seeder_map_settlement_tier()`.
    SeederMapSettlementTierUnsupportedByChainService {
        /// Unsupported requested [`SettlementTierIdentifier`].
        requested_tier: SettlementTierIdentifier,
    },
    /// Selected chain service emits a `Deployment.locators` form absent from `SeederMap`'s `expected_chain_locator_forms`.
    SeederMapChainLocatorFormUnaccepted {
        /// Unaccepted chain-service [`SwarmLocatorForm`].
        offending_service_form: SwarmLocatorForm,
    },
    /// Selected chain service emits zero `Deployment.locators` forms matching the query's `(SwarmLocatorScope, CommitmentSchemeId)`.
    SeederMapChainServiceLacksMatchingQueryLocatorForm {
        /// Unmatched [`DiscoveryLocatorQueryForm`].
        query_form: DiscoveryLocatorQueryForm,
    },
    /// Query receipt carries a run-level, compensation, or finalizer [`IdempotencyScopeKind`] forbidden on read-only discovery calls.
    InvalidReceiptIdempotencyScope {
        /// Rejected [`IdempotencyScopeKind`].
        actual_scope: IdempotencyScopeKind,
    },
    /// Query receipt requested key-only stage resumption on a [`DiscoveryEffectPosture::ReadOnlyNonIrreversible`] family.
    UnsupportedResumeByKeyOnReadOnlyFamily {
        /// Read-only family [`DiscoveryEffectPosture`].
        effect_posture: DiscoveryEffectPosture,
    },
    /// Query receipt envelope's `declared_query_form` disagrees with `payload.query_form`.
    ReceiptQueryFormMismatch {
        /// Expected [`DiscoveryLocatorQueryForm`] from `payload.query_form`.
        expected_query_form: DiscoveryLocatorQueryForm,
        /// Received [`DiscoveryLocatorQueryForm`] on the query envelope.
        received_query_form: DiscoveryLocatorQueryForm,
    },
    /// Query receipt locator count lies outside `MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY` (`1..=16`).
    ReceiptLocatorCountOutOfBounds {
        /// Received locator descriptor count.
        actual_count: usize,
        /// Minimum required locator count (`1`).
        min_count: usize,
        /// Maximum permitted multi-homed locator count (`16`).
        max_count: usize,
    },
    /// Query receipt primary locator descriptor disagrees with `payload.query_form.swarm_locator_form()`.
    ReceiptPrimaryLocatorFormMismatch {
        /// Expected primary [`SwarmLocatorForm`].
        expected_locator_form: SwarmLocatorForm,
        /// Received primary [`SwarmLocatorForm`].
        actual_locator_form: SwarmLocatorForm,
    },
    /// Query receipt secondary multi-homed locator descriptor disagrees with `payload.query_form.scope()` or `payload.query_form.scheme_id()`.
    ReceiptSecondaryLocatorScopeOrSchemeMismatch {
        /// Expected [`SwarmLocatorScope`] from `payload.query_form`.
        expected_scope: SwarmLocatorScope,
        /// Expected [`CommitmentSchemeId`] from `payload.query_form`.
        expected_scheme_id: CommitmentSchemeId,
        /// Initial offending secondary [`SwarmLocatorForm`].
        offending_locator_form: SwarmLocatorForm,
    },
    /// Member candidate-batch receipt attributes candidates to a [`DiscoveryIdentifier`] outside the evaluated declaration scope.
    UnexpectedBatchSourceMember {
        /// Unexpected [`DiscoveryIdentifier`].
        received_member: DiscoveryIdentifier,
    },
    /// Member candidate-batch receipt's `DiscoveryMemberOutputForm` disagrees with the member's computed output form.
    MemberBatchOutputFormMismatch {
        /// Evaluated [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Computed [`DiscoveryMemberOutputForm`].
        expected_output_form: DiscoveryMemberOutputForm,
        /// Received [`DiscoveryMemberOutputForm`].
        received_output_form: DiscoveryMemberOutputForm,
    },
    /// Member candidate-batch receipt count exceeds the member's effective per-source candidate ceiling.
    MemberBatchExceedsEffectiveLimit {
        /// Evaluated [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Received candidate descriptor count.
        actual_count: usize,
        /// Effective per-member candidate ceiling.
        effective_limit: usize,
    },
    /// Member candidate-batch receipt contains a [`CandidatePeerForm`] disagreeing with `expected_output_form.candidate_peer_form()`.
    MemberBatchCandidateFormMismatch {
        /// Evaluated [`DiscoveryIdentifier`].
        member: DiscoveryIdentifier,
        /// Expected [`CandidatePeerForm`].
        expected_candidate_form: CandidatePeerForm,
        /// Initial offending [`CandidatePeerForm`].
        offending_candidate_form: CandidatePeerForm,
    },
}
