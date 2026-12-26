//! Endpoint fault postures, relational boundary proof witnesses, invariant-checked state records, named ledger-entry structs, and [`ChainPortSubstitute`] for [`super`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use protocol_products::deployment_identity::{
    DeploymentId, EntitlementId, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::ChainMemberDeclaration;
use crate::error::{
    ChainPreEffectDisposition, ValidChainQuorumRefusal, ValidServiceDeclarationFailure,
};
use crate::ledger_views::{
    AssetLedgerStateView, AuthorizationBatchPageView, AuthorizationEvaluationBatchRequest,
    AuthorizationItemEvaluation, ChainAccountStateView, ChainIdentifier, ChainResourceEstimate,
    DeploymentLedgerRecordView, EntitlementIntervalStateView, EntitlementTransitionRecordView,
    GrantRequestBatchPageView, PaymentLockStateView, RecoveredArchiveEnvelope,
    ReferenceTierInspectionView, SettlementReference,
};
use crate::port::ChainProofVerificationOutcome;

use super::interface::{
    ChainSubstituteChainAgnosticPosture, ChainSubstituteError, ChainSubstituteTransferStage,
};

/// Conflicting view and `< 4 KiB` proof-corruption overlay served by an endpoint under [`ChainSubstituteActivePosture::DivergentOverlay`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteDivergentOverlay {
    /// Settlement reference at which this endpoint diverges from canonical peers.
    pub target_reference: SettlementReference,
    /// Optional conflicting single-attempt authorization evaluation served at `target_reference`.
    pub conflicting_evaluation: Option<AuthorizationItemEvaluation>,
    /// Optional conflicting authorization batch page served at `target_reference`.
    pub conflicting_batch_page: Option<AuthorizationBatchPageView>,
    /// Optional conflicting entitlement interval state served at `target_reference`.
    pub conflicting_interval_state: Option<EntitlementIntervalStateView>,
    /// When `true` on `ChainPq`, `verify_state_and_event_proofs` returns `EndpointDataCorruption` (`XA-06`).
    pub corrupt_proof_verification: bool,
}

/// Closed seven-arm endpoint health and fault-injection posture for [`ChainPortSubstitute`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainSubstituteActivePosture {
    /// Endpoint serves canonical seeded state with zero fault injection.
    HealthyCanonical,
    /// Endpoint rejects pre-fold `read_service_declaration` with `failure` and post-admission reads as unavailable.
    PreFoldFault {
        /// Compile-time-valid pre-fold failure arm constructed via `ServiceDeclarationRefusal::from_valid`.
        failure: ValidServiceDeclarationFailure,
        /// Whether to attach a boxed [`super::ChainSubstituteMemberError::PreFoldTransportTimeout`] opaque source.
        attach_member_source: bool,
    },
    /// Endpoint simulates transport/RPC unavailability on both pre-fold and post-admission reads.
    TransportUnavailable,
    /// Endpoint serves a lagging head reference behind canonical peers.
    LaggingBehindHead {
        /// Lagging settlement reference reported by head discovery.
        lagging_head: SettlementReference,
        /// Matching inspection view whose `read_reference()` equals `lagging_head`.
        canonical_inspection: ReferenceTierInspectionView,
    },
    /// Endpoint serves a stalled head reference exceeding `τ_soft` freshness windows.
    StalledHeadReference {
        /// Stalled settlement reference reported by head discovery.
        stalled_head: SettlementReference,
        /// Matching inspection view whose `read_reference()` equals `stalled_head`.
        canonical_inspection: ReferenceTierInspectionView,
    },
    /// Endpoint serves conflicting state or corrupted `Chain_PQ` proofs at `target_reference`.
    DivergentOverlay(Box<ChainSubstituteDivergentOverlay>),
    /// Endpoint injects a post-admission `2`-of-`3` [`crate::error::ChainQuorumRefusal`].
    QuorumFault {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: ChainPreEffectDisposition,
        /// Compile-time-valid quorum refusal aligned to the called operation on emission.
        refusal: ValidChainQuorumRefusal,
    },
}

/// Boundary constructor parameters for [`VerifiedChainDeclarationAndHead::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedChainDeclarationAndHeadConstructorParams {
    /// Pre-fold validated member declaration.
    pub member_declaration: ChainMemberDeclaration,
    /// Canonical settlement head matching `member_declaration`'s chain and numeric chain ID.
    pub canonical_head: SettlementReference,
    /// Canonical inspection view whose `read_reference()` equals `canonical_head`.
    pub canonical_inspection: ReferenceTierInspectionView,
}

/// Two-arm boundary constructor return type for [`VerifiedChainDeclarationAndHead::try_new`].
pub type VerifiedChainDeclarationAndHeadTryNewReturn =
    Result<VerifiedChainDeclarationAndHead, ChainSubstituteError>;

/// Relational witness proving `member_declaration`, `canonical_head`, and `canonical_inspection` agree on chain, numeric chain ID, and head reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedChainDeclarationAndHead {
    pub(super) member_declaration: ChainMemberDeclaration,
    pub(super) canonical_head: SettlementReference,
    pub(super) canonical_inspection: ReferenceTierInspectionView,
}

/// Boundary constructor parameters for [`VerifiedSubstitutePostureBinding::try_new`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSubstitutePostureBindingConstructorParams {
    /// Verified declaration-and-head witness fixing chain and numeric chain ID.
    pub verified_head: VerifiedChainDeclarationAndHead,
    /// Candidate endpoint active posture validated against `verified_head`.
    pub active_posture: ChainSubstituteActivePosture,
}

/// Pre-validated parameters consumed by infallible [`VerifiedSubstitutePostureBinding::from_valid`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidChainAgnosticPostureBindingParams {
    /// Verified declaration-and-head witness.
    pub verified_head: VerifiedChainDeclarationAndHead,
    /// Narrowed chain-independent posture (`HealthyCanonical` or `TransportUnavailable`).
    pub posture: ChainSubstituteChainAgnosticPosture,
}

/// Two-arm boundary constructor return type for [`VerifiedSubstitutePostureBinding::try_new`].
pub type VerifiedSubstitutePostureBindingTryNewReturn =
    Result<VerifiedSubstitutePostureBinding, ChainSubstituteError>;

/// Relational witness proving `active_posture` agrees with `verified_head`'s chain, numeric chain ID, head inspection alignment, and proof capability (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSubstitutePostureBinding {
    pub(super) verified_head: VerifiedChainDeclarationAndHead,
    pub(super) active_posture: ChainSubstituteActivePosture,
}

/// Boundary constructor parameters for [`VerifiedAuthorizedEvaluation::try_new`] (`EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthorizedEvaluationConstructorParams {
    /// Candidate evaluation required to carry `AuthorizationDecision::Authorized`.
    pub evaluation: AuthorizationItemEvaluation,
}

/// Two-arm boundary constructor return type for [`VerifiedAuthorizedEvaluation::try_new`].
pub type VerifiedAuthorizedEvaluationTryNewReturn =
    Result<VerifiedAuthorizedEvaluation, ChainSubstituteError>;

/// Relational witness proving an [`AuthorizationItemEvaluation`] carries `AuthorizationDecision::Authorized` (`EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthorizedEvaluation {
    pub(super) evaluation: AuthorizationItemEvaluation,
}

/// Boundary constructor parameters for [`ChainSubstituteEntitlementLifecycleRecord::try_new`] (`EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteEntitlementLifecycleRecordConstructorParams {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Single-asset entitlement contract principal.
    pub entitlement_contract: PrincipalId,
    /// Entitlement identifier bound to `entitlement_contract`.
    pub entitlement_id: EntitlementId,
    /// Outbound-transfer lifecycle stage (`ActiveHolderAuthorized`, `ObservedPreHardStop`, `FinalizedAtHardDestroy`, `RolledBackByPreHardReorg`).
    pub stage: ChainSubstituteTransferStage,
    /// Settlement reference at which `stage` was observed.
    pub observed_at_reference: SettlementReference,
    /// Finalized `Hard`/`Settled` destruction reference (`Some` iff `stage == FinalizedAtHardDestroy`).
    pub hard_destruction_reference: Option<SettlementReference>,
    /// Active `BS36` evaluation returned for this entitlement under `stage`.
    pub active_evaluation: AuthorizationItemEvaluation,
    /// Pre-`Hard` authorized evaluation backup restored on pre-`Hard` reorg rollback (`None` on `FinalizedAtHardDestroy`).
    pub pre_hard_authorized_backup: Option<AuthorizationItemEvaluation>,
}

/// Pre-validated parameters consumed by infallible [`ChainSubstituteEntitlementLifecycleRecord::from_valid`] (`EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidAuthorizedLifecycleRecordParams {
    /// Verified `Authorized` evaluation fixing chain, contract, entitlement ID, and observed reference.
    pub verified_authorized: VerifiedAuthorizedEvaluation,
}

/// Two-arm boundary constructor return type for [`ChainSubstituteEntitlementLifecycleRecord::try_new`].
pub type ChainSubstituteEntitlementLifecycleRecordTryNewReturn =
    Result<ChainSubstituteEntitlementLifecycleRecord, ChainSubstituteError>;

/// Invariant-checked `EC-08` outbound-transfer lifecycle record making premature pre-`Hard` destruction and unfinalized `Hard` states unrepresentable (`EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteEntitlementLifecycleRecord {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) stage: ChainSubstituteTransferStage,
    pub(super) observed_at_reference: SettlementReference,
    pub(super) hard_destruction_reference: Option<SettlementReference>,
    pub(super) active_evaluation: AuthorizationItemEvaluation,
    pub(super) pre_hard_authorized_backup: Option<AuthorizationItemEvaluation>,
}

/// Boundary constructor parameters for [`ChainSubstituteSupersededReorgEntry::try_new`] (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteSupersededReorgEntryConstructorParams {
    /// Pre-`Hard` (`Included` or `Soft`) reference superseded by chain reorganization.
    pub superseded_reference: SettlementReference,
    /// Inspection view whose `read_reference()` equals `superseded_reference`.
    pub superseded_inspection: ReferenceTierInspectionView,
    /// Optional distinct same-chain, same-`chain_id_number` replacement reference.
    pub replacement_reference: Option<SettlementReference>,
}

/// Two-arm boundary constructor return type for [`ChainSubstituteSupersededReorgEntry::try_new`].
pub type ChainSubstituteSupersededReorgEntryTryNewReturn =
    Result<ChainSubstituteSupersededReorgEntry, ChainSubstituteError>;

/// Validated pre-`Hard` reorganization entry pairing a superseded `Included`/`Soft` reference with its inspection view and optional replacement (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteSupersededReorgEntry {
    pub(super) superseded_reference: SettlementReference,
    pub(super) superseded_inspection: ReferenceTierInspectionView,
    pub(super) replacement_reference: Option<SettlementReference>,
}

/// Boundary constructor parameters for [`ChainSubstituteTierTimeline::try_new`] (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteTierTimelineConstructorParams {
    /// Target chain member.
    pub chain_identifier: ChainIdentifier,
    /// Uniform numeric chain ID shared across all timeline entries.
    pub chain_id_number: u64,
    /// Non-empty map of canonical tier heads satisfying monotonic `Settled <= Hard <= Soft <= Included` height and timestamp ordering.
    pub tier_heads: BTreeMap<SettlementTierIdentifier, SettlementReference>,
    /// Bounded duplicate-free canonical inspection views disjoint from `superseded_reorgs`.
    pub canonical_inspections: Vec<ReferenceTierInspectionView>,
    /// Bounded duplicate-free pre-`Hard` superseded reorganization entries disjoint from canonical state.
    pub superseded_reorgs: Vec<ChainSubstituteSupersededReorgEntry>,
}

/// Pre-validated parameters consumed by infallible [`ChainSubstituteTierTimeline::from_valid`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidChainSubstituteTierTimelineParams {
    /// Verified declaration-and-head witness seeding one canonical tier head and inspection.
    pub verified_head: VerifiedChainDeclarationAndHead,
}

/// Two-arm boundary constructor return type for [`ChainSubstituteTierTimeline::try_new`].
pub type ChainSubstituteTierTimelineTryNewReturn =
    Result<ChainSubstituteTierTimeline, ChainSubstituteError>;

/// Invariant-checked monotonic settlement-tier timeline modeling canonical heads and superseded pre-`Hard` reorganizations disjointly (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteTierTimeline {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) chain_id_number: u64,
    pub(super) tier_heads: BTreeMap<SettlementTierIdentifier, SettlementReference>,
    pub(super) canonical_inspections: Vec<ReferenceTierInspectionView>,
    pub(super) superseded_reorgs: Vec<ChainSubstituteSupersededReorgEntry>,
}

/// Named lookup key indexing append-only `AliasRecord` bindings by `(namespace, opaque_version_key)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainSubstituteAliasKey {
    /// Printable-ASCII registry namespace (`1..=128` bytes).
    pub namespace: String,
    /// Uninterpreted opaque version key bytes (`1..=256` bytes).
    pub opaque_version_key: Vec<u8>,
}

/// Named asset-table entry pairing [`AssetLedgerStateView`] with its registered state-locked `DeploymentId`s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteAssetEntry {
    /// Snapshot of asset aliases, escrow/claim posture, unbounded supply, and live/retired parameter sets.
    pub asset_state: AssetLedgerStateView,
    /// State-locked `DeploymentId`s registered for this asset.
    pub registered_deployments: Vec<DeploymentId>,
}

/// Named entitlement-table entry pairing interval state, optional payment lock, and delivery-only transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteEntitlementViewsEntry {
    /// Single-asset bearer interval state view.
    pub interval_state: EntitlementIntervalStateView,
    /// Optional active or latest `CAIP-19` payment lock state.
    pub active_or_latest_lock: Option<PaymentLockStateView>,
    /// Delivery-only reentrancy-guarded transition records.
    pub transitions: Vec<EntitlementTransitionRecordView>,
}

/// Named authorization batch-page table entry pairing request coordinates with its validated page view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteBatchPageEntry {
    /// Zero-gas `BS36` batch request key.
    pub batch_request: AuthorizationEvaluationBatchRequest,
    /// Validated paginated batch evaluation view.
    pub page_view: AuthorizationBatchPageView,
}

/// Named grant-request page table entry pairing filter and pagination coordinates with its validated page view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteGrantPageEntry {
    /// Target asset Merkle root.
    pub asset_root: MerkleRoot,
    /// Whether closed grant requests are included in `page_view`.
    pub include_closed_requests: bool,
    /// Optional requester principal filter.
    pub requester_filter: Option<PrincipalId>,
    /// Zero-based pagination offset.
    pub page_offset: u32,
    /// Maximum grant-request records requested on this page (`1..=256`).
    pub max_page_items: u16,
    /// Validated zero-authority grant-request batch page.
    pub page_view: GrantRequestBatchPageView,
}

/// Boundary constructor parameters for [`ChainSubstituteInitialState::try_new`] (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteInitialStateConstructorParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Pre-fold validated member declaration matching `chain_identifier`.
    pub member_declaration: ChainMemberDeclaration,
    /// Active endpoint health/fault posture validated against `member_declaration`.
    pub active_posture: ChainSubstituteActivePosture,
    /// Monotonic settlement-tier timeline matching `(chain_identifier, chain_id_number)`.
    pub tier_timeline: ChainSubstituteTierTimeline,
    /// Bounded duplicate-free `EC-08` entitlement lifecycle records.
    pub entitlement_lifecycles: Vec<ChainSubstituteEntitlementLifecycleRecord>,
    /// Bounded duplicate-free single-attempt authorization evaluations.
    pub authorization_evaluations: Vec<AuthorizationItemEvaluation>,
    /// Bounded duplicate-free authorization batch pages.
    pub authorization_batch_pages: Vec<ChainSubstituteBatchPageEntry>,
    /// Bounded duplicate-free deployment and locator views.
    pub deployments: Vec<DeploymentLedgerRecordView>,
    /// Bounded asset-state map keyed by `MerkleRoot`.
    pub assets_by_root: BTreeMap<MerkleRoot, ChainSubstituteAssetEntry>,
    /// Bounded alias-to-root map whose target roots exist in `assets_by_root`.
    pub aliases_to_root: BTreeMap<ChainSubstituteAliasKey, MerkleRoot>,
    /// Bounded duplicate-free entitlement interval, lock, and transition views.
    pub entitlement_views: Vec<ChainSubstituteEntitlementViewsEntry>,
    /// Bounded duplicate-free zero-authority grant-request pages.
    pub grant_request_pages: Vec<ChainSubstituteGrantPageEntry>,
    /// Bounded account state map keyed by account `PrincipalId`.
    pub accounts_by_principal: BTreeMap<PrincipalId, ChainAccountStateView>,
    /// Bounded duplicate-free chain-aligned proof verification outcomes.
    pub proof_verifications: Vec<ChainProofVerificationOutcome>,
    /// Bounded duplicate-free recovered archive `E_n` envelopes.
    pub archive_envelopes: Vec<RecoveredArchiveEnvelope>,
    /// Bounded duplicate-free fee and vector resource estimates.
    pub resource_estimates: Vec<ChainResourceEstimate>,
}

/// Pre-validated parameters consumed by infallible [`ChainSubstituteInitialState::from_valid`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidChainSubstituteInitialStateParams {
    /// Verified declaration, head, and chain-aligned active posture binding.
    pub posture_binding: VerifiedSubstitutePostureBinding,
}

/// Two-arm boundary constructor return type for [`ChainSubstituteInitialState::try_new`].
pub type ChainSubstituteInitialStateTryNewReturn =
    Result<ChainSubstituteInitialState, ChainSubstituteError>;

/// Validated bounded initial snapshot consumed infallibly by [`ChainPortSubstitute::new`] (`XA-06`, `EC-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSubstituteInitialState {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) member_declaration: ChainMemberDeclaration,
    pub(super) active_posture: ChainSubstituteActivePosture,
    pub(super) tier_timeline: ChainSubstituteTierTimeline,
    pub(super) entitlement_lifecycles: Vec<ChainSubstituteEntitlementLifecycleRecord>,
    pub(super) authorization_evaluations: Vec<AuthorizationItemEvaluation>,
    pub(super) authorization_batch_pages: Vec<ChainSubstituteBatchPageEntry>,
    pub(super) deployments: Vec<DeploymentLedgerRecordView>,
    pub(super) assets_by_root: BTreeMap<MerkleRoot, ChainSubstituteAssetEntry>,
    pub(super) aliases_to_root: BTreeMap<ChainSubstituteAliasKey, MerkleRoot>,
    pub(super) entitlement_views: Vec<ChainSubstituteEntitlementViewsEntry>,
    pub(super) grant_request_pages: Vec<ChainSubstituteGrantPageEntry>,
    pub(super) accounts_by_principal: BTreeMap<PrincipalId, ChainAccountStateView>,
    pub(super) proof_verifications: Vec<ChainProofVerificationOutcome>,
    pub(super) archive_envelopes: Vec<RecoveredArchiveEnvelope>,
    pub(super) resource_estimates: Vec<ChainResourceEstimate>,
}

/// Infallible constructor parameters for [`ChainPortSubstitute::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainPortSubstituteConstructorParams {
    /// Pre-validated initial ledger snapshot, timeline, and active endpoint posture.
    pub initial_state: ChainSubstituteInitialState,
}

pub(super) struct ChainPortSubstituteMutableState {
    pub(super) member_declaration: ChainMemberDeclaration,
    pub(super) active_posture: ChainSubstituteActivePosture,
    pub(super) tier_timeline: ChainSubstituteTierTimeline,
    pub(super) entitlement_lifecycles: Vec<ChainSubstituteEntitlementLifecycleRecord>,
    pub(super) authorization_evaluations: Vec<AuthorizationItemEvaluation>,
    pub(super) authorization_batch_pages: Vec<ChainSubstituteBatchPageEntry>,
    pub(super) deployments: Vec<DeploymentLedgerRecordView>,
    pub(super) assets_by_root: BTreeMap<MerkleRoot, ChainSubstituteAssetEntry>,
    pub(super) aliases_to_root: BTreeMap<ChainSubstituteAliasKey, MerkleRoot>,
    pub(super) entitlement_views: Vec<ChainSubstituteEntitlementViewsEntry>,
    pub(super) grant_request_pages: Vec<ChainSubstituteGrantPageEntry>,
    pub(super) accounts_by_principal: BTreeMap<PrincipalId, ChainAccountStateView>,
    pub(super) proof_verifications: Vec<ChainProofVerificationOutcome>,
    pub(super) archive_envelopes: Vec<RecoveredArchiveEnvelope>,
    pub(super) resource_estimates: Vec<ChainResourceEstimate>,
}

/// Stateful in-memory [`crate::port::IChainPort`] substitute behind `test-support` across Stage-1 `Base` and Stage-2 `Chain_PQ` (`XA-06`, `EC-08`).
///
/// Acquires its private [`Mutex`] solely inside synchronous blocks that drop the guard before returning ready futures, recovering poisoned guards via `PoisonError::into_inner` with zero `unwrap`, `expect`, or `panic!`.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, BRANCH-INITIAL-STATE-VALID-FROM-VALID-AND-SUBSTITUTE-NEW, BRANCH-CONFIGURE-POSTURE-SUCCESS
/// // Contract: ChainPortSubstitute::new constructs a stateful IChainPort handle from ValidChainSubstituteInitialStateParams and transitions active posture atomically via configure_endpoint_posture.
/// // Arrange: Base VerifiedChainDeclarationAndHead, ValidChainAgnosticPostureBindingParams (HealthyCanonical), and ConfigureEndpointPosturePayload (TransportUnavailable).
/// // Act: construct ChainPortSubstitute::new, inspect chain_identifier(), endpoint_health(), and Debug, then call configure_endpoint_posture.
/// // Assert: initial health is HealthyCanonical, Debug contains chain and health names, and configure_endpoint_posture transitions health to TransportUnavailable.
/// use chain_port::ledger_views::ChainIdentifier;
/// use chain_port::port_substitute::{
///     ChainPortSubstitute, ChainPortSubstituteConstructorParams, ChainSubstituteActivePosture,
///     ChainSubstituteChainAgnosticPosture, ChainSubstituteEndpointHealth, ChainSubstituteError,
///     ChainSubstituteInitialState, ConfigureEndpointPostureParams, ConfigureEndpointPosturePayload,
///     ValidChainAgnosticPostureBindingParams, ValidChainSubstituteInitialStateParams,
///     VerifiedChainDeclarationAndHeadOverrides, VerifiedSubstitutePostureBinding,
///     build_verified_chain_declaration_and_head,
/// };
///
/// // Arrange
/// let verified_head = build_verified_chain_declaration_and_head(
///     VerifiedChainDeclarationAndHeadOverrides::default(),
/// );
/// let binding = VerifiedSubstitutePostureBinding::from_valid(
///     ValidChainAgnosticPostureBindingParams {
///         verified_head,
///         posture: ChainSubstituteChainAgnosticPosture::HealthyCanonical,
///     },
/// );
/// let initial_state = ChainSubstituteInitialState::from_valid(
///     ValidChainSubstituteInitialStateParams {
///         posture_binding: binding,
///     },
/// );
///
/// // Act
/// let substitute = ChainPortSubstitute::new(ChainPortSubstituteConstructorParams { initial_state });
/// let debug_before = format!("{substitute:?}");
/// let updated = substitute.configure_endpoint_posture(
///     ConfigureEndpointPostureParams {
///         expected_chain: ChainIdentifier::Base,
///     },
///     ConfigureEndpointPosturePayload {
///         posture: ChainSubstituteActivePosture::TransportUnavailable,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(substitute.chain_identifier(), ChainIdentifier::Base);
/// assert!(debug_before.contains("base"));
/// assert!(debug_before.contains("healthy_canonical"));
/// assert_eq!(updated.active_health, ChainSubstituteEndpointHealth::TransportUnavailable);
/// assert_eq!(
///     substitute.endpoint_health(),
///     ChainSubstituteEndpointHealth::TransportUnavailable
/// );
/// # Ok::<(), ChainSubstituteError>(())
/// ```
pub struct ChainPortSubstitute {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) state: Mutex<ChainPortSubstituteMutableState>,
}
