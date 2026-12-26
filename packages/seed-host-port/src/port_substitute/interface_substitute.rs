//! Stateful in-memory [`SeedHostPortSubstitute`], constructor and control parameter/payload/response structs, [`SeedHostSubstituteSnapshot`], and internal mutex-guarded custody state types for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecordForm, IdempotencyStoreDeclaration,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteSnapshot,
};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    MerkleCustodyChallengeRequestView, MerkleRoot, MerkleRootProduct,
};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use crate::declaration::{
    ObjectSeedingDirective, SeedHostCapacitySnapshot, SeedHostCustodyAuditStatus,
    SeedHostCustodyState, SeedHostDeclaration, SeedHostDeduplicationIdentity, SeedHostHoldingKind,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutput, SeedHostOutputForm,
    SeedHostPlanParams, SeedHostSingleUseTicket,
};
use crate::error::{SeedHostBoundaryError, SeedHostError};

use super::interface_contract::SeedHostSubstituteHarness;
use super::interface_identifiers::{
    ChallengeSimulationTarget, SeedHostChallengeSimulationMode, SeedHostSubstituteState,
};

/// Ordered composite holding key pairing [`SeedHostObjectRole`] and `64`-byte [`MerkleRoot`].
pub(super) type HoldingMapKey = (SeedHostObjectRole, MerkleRoot);

#[derive(Clone)]
pub(super) struct StoredHoldingBaseline {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) total_byte_length: u64,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) custody_state: SeedHostCustodyState,
    pub(super) audit_status: Option<SeedHostCustodyAuditStatus>,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) object_bytes: Option<Vec<u8>>,
    pub(super) lru_sequence: u64,
}

#[derive(Clone)]
pub(super) struct StoredHoldingEntry {
    pub(super) active: StoredHoldingBaseline,
    pub(super) committed_baseline: Option<StoredHoldingBaseline>,
    pub(super) pending_provisional_eviction: bool,
}

#[derive(Clone)]
pub(super) struct PendingPinSpec {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) total_byte_length: u64,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) object_bytes: Option<Vec<u8>>,
}

#[derive(Clone)]
pub(super) struct PendingUpdatePolicySpec {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) locators: Vec<SwarmLocatorProduct>,
}

#[derive(Clone)]
pub(super) struct PendingSettlementSpec {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) root: MerkleRoot,
}

#[derive(Clone)]
pub(super) struct PendingEvictVoluntarySpec {
    pub(super) target_key: Option<HoldingMapKey>,
}

#[derive(Clone)]
pub(super) enum PendingStageAction {
    PinCustody(Box<PendingPinSpec>),
    FinalizeCustody(PendingSettlementSpec),
    CompensateCustody(PendingSettlementSpec),
    UpdateHoldingPolicy(Box<PendingUpdatePolicySpec>),
    EvictVoluntary(PendingEvictVoluntarySpec),
}

#[derive(Clone)]
pub(super) struct PendingInFlightStage {
    pub(super) operation: SeedHostOperationKind,
    pub(super) expected_output_form: SeedHostOutputForm,
    pub(super) input_fingerprint: boundary_wrappers::idempotency_primitives::InputFingerprint,
    pub(super) deduplication_identity: SeedHostDeduplicationIdentity,
    pub(super) single_use_ticket_form: Option<SingleUseFormDescriptor>,
    pub(super) ticket_deployment_id: Option<DeploymentId>,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) action: PendingStageAction,
}

#[derive(Clone)]
pub(super) struct SettledStageReplayEntry {
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) output: Option<SeedHostOutput>,
}

pub(super) struct SubstituteCustodyState {
    pub(super) active_state: SeedHostSubstituteState,
    pub(super) default_challenge_mode: SeedHostChallengeSimulationMode,
    pub(super) lru_sequence: u64,
    pub(super) obligated_bytes: u64,
    pub(super) voluntary_bytes: u64,
    pub(super) obligated_object_count: u64,
    pub(super) voluntary_object_count: u64,
    pub(super) holdings: BTreeMap<HoldingMapKey, StoredHoldingEntry>,
    pub(super) challenge_overrides: BTreeMap<HoldingMapKey, SeedHostChallengeSimulationMode>,
    pub(super) pending_stages: BTreeMap<StageIdempotencyKey, PendingInFlightStage>,
    pub(super) settled_outputs: BTreeMap<StageIdempotencyKey, SettledStageReplayEntry>,
}

/// Constructor parameters for [`SeedHostPortSubstitute::try_new`] validating initial virtual clock, `32`-byte `WrappingKey`, store timing policy, and optional backing store confinement.
#[derive(Clone)]
pub struct SeedHostPortSubstituteConstructorParams {
    /// Bound member capability, authority-scope, codec, and finality declaration (`Owned` or `Rqbit`).
    pub declaration: SeedHostDeclaration,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: SeedHostSubstituteState,
    /// Default Option C1 custody-challenge simulation mode applied absent a per-holding override.
    pub default_challenge_mode: SeedHostChallengeSimulationMode,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` driving `KMAC256` fingerprinting, store encryption, and Bao path authentication.
    pub digest_secret: SecretWrapper,
    /// Holder-scoped [`IdempotencyNamespace`] confining backing store records.
    pub store_namespace: IdempotencyNamespace,
    /// Lease and retention timing policy validated against the backing store declaration.
    pub store_timing_policy: RetentionAndLeasePolicy,
    /// Optional externally constructed backing [`IdempotencyStorePortSubstitute`] confined to `store_namespace`.
    pub backing_idempotency_store: Option<IdempotencyStorePortSubstitute>,
}

/// Infallible constructor parameters for [`SeedHostPortSubstitute::from_harness`] reusing an already-validated [`SeedHostSubstituteHarness`].
#[derive(Clone, PartialEq, Eq)]
pub struct SeedHostSubstituteFromHarnessParams {
    /// Already-validated [`SeedHostSubstituteHarness`] supplying digest secret, store namespace, and timing policy.
    pub harness: SeedHostSubstituteHarness,
    /// Member declaration bound to the constructed substitute handle.
    pub declaration: SeedHostDeclaration,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: SeedHostSubstituteState,
    /// Default Option C1 custody-challenge simulation mode applied absent a per-holding override.
    pub default_challenge_mode: SeedHostChallengeSimulationMode,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds.
    pub initial_unix_millis: NonZeroU64,
}

/// Stateful in-memory [`crate::port::ISeedHostPort`] substitute modeling `bytes64`-root multi-homed custody, monotonic retention, deterministic LRU eviction, Option C1 Merkle custody challenges, and lease-fenced durability (`SW-04`, `SW-05`).
///
/// # Examples
///
/// ```
/// // Covers: SW-04@v3, SW-05@v3, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-READ-DECLARATION, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-ADVANCE-VIRTUAL-CLOCK-SUCCESS, BRANCH-INSPECT-SNAPSHOT
/// // Contract: SeedHostPortSubstitute initializes via try_new, exposes its bound declaration without locking, transitions states, advances its virtual clock, and projects a secret-free snapshot.
/// // Arrange: valid SeedHostPortSubstituteConstructorParams at initial_unix_millis 1_700_000_000_000.
/// // Act: construct the substitute, read its declaration, transition to PreEffectUnavailable, advance the clock by 500ms, and inspect its snapshot.
/// // Assert: snapshot reports PreEffectUnavailable, advanced timestamp 1_700_000_000_500, and 0 holdings.
/// use seed_host_port::port_substitute::{
///     AdvanceSeedHostClockParamsOverrides, AdvanceSeedHostClockPayloadOverrides,
///     InspectSeedHostSnapshotParamsOverrides, InspectSeedHostSnapshotPayloadOverrides,
///     ReadSubstituteDeclarationParamsOverrides, ReadSubstituteDeclarationPayloadOverrides,
///     SeedHostPortSubstitute, SeedHostPortSubstituteConstructorParamsOverrides,
///     SeedHostSubstituteState, TransitionSeedHostStateParamsOverrides,
///     TransitionSeedHostStatePayloadOverrides, build_advance_seed_host_clock_params,
///     build_advance_seed_host_clock_payload, build_inspect_seed_host_snapshot_params,
///     build_inspect_seed_host_snapshot_payload, build_read_substitute_declaration_params,
///     build_read_substitute_declaration_payload,
///     build_seed_host_port_substitute_constructor_params,
///     build_transition_seed_host_state_params, build_transition_seed_host_state_payload,
/// };
///
/// // Arrange
/// let params = build_seed_host_port_substitute_constructor_params(
///     SeedHostPortSubstituteConstructorParamsOverrides {
///         initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
/// let expected_decl = params.declaration.clone();
///
/// // Act
/// let sub = SeedHostPortSubstitute::try_new(params)?;
/// let decl = sub.declaration(
///     build_read_substitute_declaration_params(ReadSubstituteDeclarationParamsOverrides),
///     build_read_substitute_declaration_payload(ReadSubstituteDeclarationPayloadOverrides),
/// );
/// let transitioned = sub.transition_service_state(
///     build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
///         target_state: Some(SeedHostSubstituteState::PreEffectUnavailable),
///     }),
///     build_transition_seed_host_state_payload(TransitionSeedHostStatePayloadOverrides),
/// );
/// let advanced = sub.advance_virtual_clock(
///     build_advance_seed_host_clock_params(AdvanceSeedHostClockParamsOverrides {
///         delta_millis: Some(500),
///     }),
///     build_advance_seed_host_clock_payload(AdvanceSeedHostClockPayloadOverrides),
/// )?;
/// let snapshot = sub.inspect_snapshot(
///     build_inspect_seed_host_snapshot_params(InspectSeedHostSnapshotParamsOverrides::default()),
///     build_inspect_seed_host_snapshot_payload(InspectSeedHostSnapshotPayloadOverrides),
/// );
///
/// // Assert
/// assert_eq!(decl, expected_decl);
/// assert_eq!(transitioned.previous_state, SeedHostSubstituteState::Healthy);
/// assert_eq!(transitioned.active_state, SeedHostSubstituteState::PreEffectUnavailable);
/// assert_eq!(advanced.current_unix_millis, 1_700_000_000_500);
/// assert_eq!(snapshot.active_state, SeedHostSubstituteState::PreEffectUnavailable);
/// assert_eq!(snapshot.current_unix_millis, 1_700_000_000_500);
/// assert_eq!(snapshot.total_holding_count, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct SeedHostPortSubstitute {
    pub(super) declaration: SeedHostDeclaration,
    pub(super) digest_secret: SecretWrapper,
    pub(super) store_declaration: IdempotencyStoreDeclaration,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) backing_store: IdempotencyStorePortSubstitute,
    pub(super) shared_state: Arc<Mutex<SubstituteCustodyState>>,
}

/// Fieldless control parameter bundle for [`SeedHostPortSubstitute::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadSubstituteDeclarationParams;

/// Fieldless invocation payload for [`SeedHostPortSubstitute::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadSubstituteDeclarationPayload;

/// Control parameter bundle for [`SeedHostPortSubstitute::scope_authority`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeSubstituteAuthorityParams {
    /// Narrowed holder-scoped [`SeedHostDeclaration`] preserving `member_id` and fitting within the current authority scope.
    pub scoped_declaration: SeedHostDeclaration,
}

/// Fieldless invocation payload for [`SeedHostPortSubstitute::scope_authority`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeSubstituteAuthorityPayload;

/// Control parameter bundle for [`SeedHostPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionSeedHostStateParams {
    /// Target explicit outer-edge refusal or healthy operational state.
    pub target_state: SeedHostSubstituteState,
}

/// Fieldless invocation payload for [`SeedHostPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionSeedHostStatePayload;

/// Outcome record returned by [`SeedHostPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostStateTransitioned {
    /// Previous active [`SeedHostSubstituteState`].
    pub previous_state: SeedHostSubstituteState,
    /// Newly active [`SeedHostSubstituteState`].
    pub active_state: SeedHostSubstituteState,
}

/// Control parameter bundle for [`SeedHostPortSubstitute::configure_challenge_simulation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigureChallengeSimulationParams {
    /// Deterministic Option C1 custody-challenge simulation mode to apply.
    pub mode: SeedHostChallengeSimulationMode,
}

/// Payload bundle for [`SeedHostPortSubstitute::configure_challenge_simulation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigureChallengeSimulationPayload {
    /// Substitute-wide default or per-holding `(object_role, target_root)` target.
    pub target: ChallengeSimulationTarget,
}

/// Outcome record returned by [`SeedHostPortSubstitute::configure_challenge_simulation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChallengeSimulationConfigured {
    /// Previously active [`SeedHostChallengeSimulationMode`] for `target`.
    pub previous_mode: SeedHostChallengeSimulationMode,
    /// Newly active [`SeedHostChallengeSimulationMode`] for `target`.
    pub active_mode: SeedHostChallengeSimulationMode,
    /// Updated [`ChallengeSimulationTarget`].
    pub target: ChallengeSimulationTarget,
}

/// Control parameter bundle for [`SeedHostPortSubstitute::stage_resuming_transfer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageResumingTransferParams {
    /// Target ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Obligated or voluntary retention reason for the incomplete transfer.
    pub holding_kind: SeedHostHoldingKind,
    /// Initial seeding directive (`Seed` or `DoNotSeed`).
    pub seeding_directive: ObjectSeedingDirective,
    /// Declared total object byte length accounted against authority quota.
    pub total_byte_length: u64,
}

/// Payload bundle for [`SeedHostPortSubstitute::stage_resuming_transfer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageResumingTransferPayload {
    /// Target `bytes64` [`MerkleRootProduct`] decoded via receipt decoder.
    pub object_root: MerkleRootProduct,
    /// Optional bound [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional bound [`ParameterSetDigest`] (`Sidecar` only).
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional validated [`PieceGeometryProduct`] (`Ciphertext` only).
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Bounded multi-homed [`SwarmLocatorProduct`] list (`0..=MAX_OBJECT_SWARM_LOCATORS`).
    pub locators: Vec<SwarmLocatorProduct>,
}

/// Control parameter bundle for [`SeedHostPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSeedHostClockParams {
    /// Deterministic virtual-clock delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`SeedHostPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSeedHostClockPayload;

/// Fieldless control parameter bundle for [`SeedHostPortSubstitute::reconcile_dependencies`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildSubstituteReconcileDepsParams;

/// Fieldless invocation payload for [`SeedHostPortSubstitute::reconcile_dependencies`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildSubstituteReconcileDepsPayload;

/// Control parameter bundle for [`SeedHostPortSubstitute::reconcile_parameters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildSubstituteReconcileParams {
    /// Fold-admitted irreversible [`SeedHostPlanParams`] bound into the resulting [`crate::reconcile::SeedHostReconcileParams`].
    pub seed_host_plan_params: SeedHostPlanParams,
}

/// Fieldless invocation payload for [`SeedHostPortSubstitute::reconcile_parameters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BuildSubstituteReconcilePayload;

/// Control parameter bundle for [`SeedHostPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSeedHostSnapshotParams {
    /// Optional object-role filter restricting projected holding counters.
    pub role_filter: Option<SeedHostObjectRole>,
}

/// Fieldless invocation payload for [`SeedHostPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSeedHostSnapshotPayload;

/// Secret-free diagnostic snapshot returned by [`SeedHostPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostSubstituteSnapshot {
    /// Bound member capability and scope [`SeedHostDeclaration`].
    pub declaration: SeedHostDeclaration,
    /// Current active [`SeedHostSubstituteState`].
    pub active_state: SeedHostSubstituteState,
    /// Current substitute-wide default [`SeedHostChallengeSimulationMode`].
    pub default_challenge_mode: SeedHostChallengeSimulationMode,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Current monotonic LRU access sequence counter.
    pub lru_sequence: u64,
    /// Overflow-checked obligated and voluntary byte-capacity accounting snapshot.
    pub capacity_snapshot: SeedHostCapacitySnapshot,
    /// Total holdings matching `role_filter` (or all roles when `None`).
    pub total_holding_count: usize,
    /// Archive-visible verified holdings (`VerifiedSeeding` / `VerifiedPaused`) matching `role_filter`.
    pub archive_visible_holding_count: usize,
    /// Unfinalized `Provisional` holdings matching `role_filter`.
    pub provisional_holding_count: usize,
    /// Incomplete `ResumingTransfer` holdings matching `role_filter`.
    pub resuming_transfer_count: usize,
    /// Count of unsettled in-flight stage mutation specs currently awaiting completion or reconciliation.
    pub pending_in_flight_stage_count: usize,
    /// Underlying secret-free [`IdempotencyStoreSubstituteSnapshot`].
    pub idempotency_store_snapshot: IdempotencyStoreSubstituteSnapshot,
}

pub(super) struct DecodedPinPayload {
    pub(super) root: MerkleRoot,
    pub(super) object_bytes: Option<Vec<u8>>,
    pub(super) total_byte_length: u64,
    pub(super) ticket_keyed_digest: Option<KeyedDigest>,
}

pub(super) type DecodePinPayloadReturn = Result<DecodedPinPayload, SeedHostError>;

pub(super) struct DecodedFreshStage {
    pub(super) expected_output_form: SeedHostOutputForm,
    pub(super) target_root: Option<MerkleRoot>,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: SeedHostDeduplicationIdentity,
    pub(super) ticket_keyed_digest: Option<KeyedDigest>,
    pub(super) pin_object_bytes: Option<Vec<u8>>,
    pub(super) pin_total_byte_length: u64,
    pub(super) challenge_request_view: Option<MerkleCustodyChallengeRequestView>,
}

pub(super) type AcceptAndDecodeFreshReturn = Result<DecodedFreshStage, SeedHostError>;

pub(super) type OptionalTicketDigestReturn = Result<Option<KeyedDigest>, SeedHostBoundaryError>;

pub(super) type MergeLocatorsReturn = Result<Vec<SwarmLocatorProduct>, usize>;

pub(super) type EvictableLruSelection = Option<Vec<HoldingMapKey>>;

pub(super) type MutationAdmissibilityReturn =
    Result<Option<SeedHostSingleUseTicket>, SeedHostError>;
