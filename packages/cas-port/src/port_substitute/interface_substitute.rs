//! Stateful in-memory [`CasPortSubstitute`], constructor parameters, control/clock/lease/snapshot types, and internal mutex-guarded state for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleOutboardProduct, MerkleVerifiedSliceProduct,
};

use crate::declaration::{
    CasMemberDeclaration, CasProjectPinId, CasRootFormDescriptor, CasStagePlanParams,
};
use crate::port::{CasCommitVisibility, CasEvictionWarningRecord, CasOperationInput, CasOutput};

use super::interface_contract::CasSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::CasSubstituteState;

pub(super) struct RetainedCasArtifact {
    pub(super) verified_root: CtMerkle512Root,
    pub(super) root_form: CasRootFormDescriptor,
    pub(super) tarball_byte_length: u64,
    pub(super) tarball_outboard: MerkleOutboardProduct,
    pub(super) tarball_slices: Vec<MerkleVerifiedSliceProduct>,
    pub(super) visibility: CasCommitVisibility,
    pub(super) reauthorizable_after_eviction: bool,
    pub(super) resolving_projects: BTreeSet<CasProjectPinId>,
    pub(super) historical_projects: BTreeSet<CasProjectPinId>,
    pub(super) last_used_sequence: u64,
}

pub(super) struct InFlightCasStageRecord {
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) plan_params: CasStagePlanParams,
    pub(super) operation_input: CasOperationInput,
    pub(super) active_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
}

pub(super) enum SettledCasOutcome {
    CommittedOutput(Box<CasOutput>),
    ObservedFailure(Box<ObservedSettlementOutcome>),
}

pub(super) struct SettledCasStageRecord {
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) settled_fencing_token: FencingToken,
    pub(super) outcome: SettledCasOutcome,
}

pub(super) enum CasStageKeyRecord {
    InFlight(Box<InFlightCasStageRecord>),
    Settled(Box<SettledCasStageRecord>),
}

pub(super) struct CasSubstituteInnerState {
    pub(super) active_state: CasSubstituteState,
    pub(super) current_unix_millis: u64,
    pub(super) lease_duration_millis: u64,
    pub(super) last_issued_fencing_token: Option<FencingToken>,
    pub(super) last_used_sequence: u64,
    pub(super) evicted_artifact_count: u64,
    pub(super) evicted_plaintext_bytes: u64,
    pub(super) hit_count: u64,
    pub(super) miss_count: u64,
    pub(super) cross_project_reuse_count: u64,
    pub(super) eviction_warnings: Vec<CasEvictionWarningRecord>,
    pub(super) artifacts: BTreeMap<CtMerkle512Root, RetainedCasArtifact>,
    pub(super) stage_keys: BTreeMap<ExecutionStageIdempotencyKey, CasStageKeyRecord>,
}

/// Constructor parameters for [`CasPortSubstitute::try_new`] validating virtual-clock start, lease window, and `32`-byte `DerivedKeyMaterial` fingerprint key.
#[derive(Clone, PartialEq, Eq)]
pub struct CasPortSubstituteConstructorParams {
    /// Static cohesive CAS member capability and policy declaration.
    pub declaration: CasMemberDeclaration,
    /// Initial explicit outer-edge operational, refusal, or crash state.
    pub initial_state: CasSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Initial in-flight CAS lease window in milliseconds (`MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`).
    pub lease_duration_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::DerivedKeyMaterial` key computing deterministic payload fingerprints.
    pub fingerprint_key: SecretWrapper,
}

/// Infallible constructor parameters for [`CasPortSubstitute::from_subject_factory`] reusing an already-validated [`CasSubstituteSubjectFactory`].
#[derive(Clone, PartialEq, Eq)]
pub struct CasSubstituteFromFactoryParams {
    /// Already-validated [`CasSubstituteSubjectFactory`] supplying `declaration`, `default_lease_duration_millis`, and `fingerprint_key`.
    pub factory: CasSubstituteSubjectFactory,
    /// Initial explicit outer-edge operational, refusal, or crash state.
    pub initial_state: CasSubstituteState,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
}

/// Stateful in-memory [`crate::port::ICasPort`] substitute enforcing verified `CT-MERKLE-512-4K-V1` plaintext commits, provisional visibility, live-project pinning, bounded-byte LRU eviction, offline local hits, and monotonic `FencingToken` stage-key idempotency (`PR-04`, `PR-05`, `PR-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-SETUP-VALID, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-CONFIGURE-LEASE-SUCCESS, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL
/// // Contract: CasPortSubstitute initializes via try_new, transitions states, advances virtual time, reconfigures lease duration, and projects a secret-free snapshot.
/// // Arrange: valid CasPortSubstituteConstructorParams at timestamp 1_700_000_000_000 with default 30_000ms lease duration.
/// // Act: construct the substitute, transition to SymlinkEntryDetected, advance clock by 250ms, configure lease duration to 45_000ms, and inspect its snapshot.
/// // Assert: snapshot reflects SymlinkEntryDetected, timestamp 1_700_000_000_250, lease_duration_millis 45_000, and zero retained artifacts.
/// use cas_port::port_substitute::{
///     AdvanceCasSubstituteClockParamsOverrides, AdvanceCasSubstituteClockPayloadOverrides,
///     CasPortSubstitute, CasPortSubstituteConstructorParamsOverrides, CasSubstituteState,
///     ConfigureCasSubstituteLeaseParamsOverrides, ConfigureCasSubstituteLeasePayloadOverrides,
///     InspectCasSubstituteSnapshotParamsOverrides, InspectCasSubstituteSnapshotPayloadOverrides,
///     TransitionCasSubstituteStateParamsOverrides, TransitionCasSubstituteStatePayloadOverrides,
///     build_advance_cas_substitute_clock_params, build_advance_cas_substitute_clock_payload,
///     build_cas_port_substitute_constructor_params, build_configure_cas_substitute_lease_params,
///     build_configure_cas_substitute_lease_payload, build_inspect_cas_substitute_snapshot_params,
///     build_inspect_cas_substitute_snapshot_payload, build_transition_cas_substitute_state_params,
///     build_transition_cas_substitute_state_payload,
/// };
///
/// // Arrange
/// let params = build_cas_port_substitute_constructor_params(
///     CasPortSubstituteConstructorParamsOverrides {
///         initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let substitute = CasPortSubstitute::try_new(params)?;
/// let transitioned = substitute.transition_service_state(
///     build_transition_cas_substitute_state_params(TransitionCasSubstituteStateParamsOverrides {
///         target_state: Some(CasSubstituteState::SymlinkEntryDetected),
///     }),
///     build_transition_cas_substitute_state_payload(TransitionCasSubstituteStatePayloadOverrides),
/// );
/// let advanced = substitute.advance_virtual_clock(
///     build_advance_cas_substitute_clock_params(AdvanceCasSubstituteClockParamsOverrides {
///         delta_millis: Some(250),
///     }),
///     build_advance_cas_substitute_clock_payload(AdvanceCasSubstituteClockPayloadOverrides),
/// )?;
/// let configured = substitute.configure_lease_duration(
///     build_configure_cas_substitute_lease_params(ConfigureCasSubstituteLeaseParamsOverrides {
///         lease_duration_millis: Some(45_000),
///     }),
///     build_configure_cas_substitute_lease_payload(ConfigureCasSubstituteLeasePayloadOverrides),
/// )?;
/// let snap = substitute.inspect_snapshot(
///     build_inspect_cas_substitute_snapshot_params(
///         InspectCasSubstituteSnapshotParamsOverrides::default(),
///     ),
///     build_inspect_cas_substitute_snapshot_payload(InspectCasSubstituteSnapshotPayloadOverrides),
/// );
///
/// // Assert
/// assert_eq!(transitioned.previous_state, CasSubstituteState::Healthy);
/// assert_eq!(transitioned.active_state, CasSubstituteState::SymlinkEntryDetected);
/// assert_eq!(advanced.current_unix_millis, 1_700_000_000_250);
/// assert_eq!(configured.lease_duration_millis, 45_000);
/// assert_eq!(snap.active_state, CasSubstituteState::SymlinkEntryDetected);
/// assert_eq!(snap.current_unix_millis, 1_700_000_000_250);
/// assert_eq!(snap.lease_duration_millis, 45_000);
/// assert_eq!(snap.finalized_artifact_count, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct CasPortSubstitute {
    pub(super) declaration: CasMemberDeclaration,
    pub(super) fingerprint_key: SecretWrapper,
    pub(super) shared_state: Arc<Mutex<CasSubstituteInnerState>>,
}

/// Control parameters for [`CasPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionCasSubstituteStateParams {
    /// Target [`CasSubstituteState`] active for subsequent calls.
    pub target_state: CasSubstituteState,
}

/// Fieldless invocation payload for [`CasPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionCasSubstituteStatePayload;

/// State-transition confirmation returned by [`CasPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasSubstituteStateTransitioned {
    /// Previous active [`CasSubstituteState`] before transition.
    pub previous_state: CasSubstituteState,
    /// Newly active [`CasSubstituteState`] after transition.
    pub active_state: CasSubstituteState,
}

/// Control parameters for [`CasPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCasSubstituteClockParams {
    /// Virtual-clock advance delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`CasPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCasSubstituteClockPayload;

/// Virtual-clock advance confirmation returned by [`CasPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasSubstituteClockAdvanced {
    /// Virtual-clock Unix timestamp in milliseconds before advancing.
    pub previous_unix_millis: u64,
    /// Virtual-clock Unix timestamp in milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameters for [`CasPortSubstitute::configure_lease_duration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigureCasSubstituteLeaseParams {
    /// New in-flight lease duration in milliseconds (`MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`).
    pub lease_duration_millis: u64,
}

/// Fieldless invocation payload for [`CasPortSubstitute::configure_lease_duration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigureCasSubstituteLeasePayload;

/// Lease-window update confirmation returned by [`CasPortSubstitute::configure_lease_duration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasSubstituteLeaseConfigured {
    /// Previous in-flight lease duration in milliseconds.
    pub previous_lease_duration_millis: u64,
    /// Newly configured in-flight lease duration in milliseconds.
    pub lease_duration_millis: u64,
}

/// Control parameters for [`CasPortSubstitute::inspect_snapshot`] projecting secret-free CAS substitute state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectCasSubstituteSnapshotParams {
    /// Optional `CT-MERKLE-512-4K-V1` root filter projecting per-root visibility and active project pins.
    pub target_root_filter: Option<CtMerkle512Root>,
}

/// Fieldless invocation payload for [`CasPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectCasSubstituteSnapshotPayload;

/// Secret-free diagnostic snapshot returned by [`CasPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPortSubstituteSnapshot {
    /// Static cohesive CAS member capability declaration bound to the substitute.
    pub declaration: CasMemberDeclaration,
    /// Current active [`CasSubstituteState`].
    pub active_state: CasSubstituteState,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Current configured in-flight CAS lease duration in milliseconds.
    pub lease_duration_millis: u64,
    /// Highest monotonic [`FencingToken`] issued or adopted across mutating operations.
    pub last_issued_fencing_token: Option<FencingToken>,
    /// Count of retained `ServeableFinalized` plaintext artifacts.
    pub finalized_artifact_count: u64,
    /// Count of retained `ProvisionalAwaitingFinalizer` plaintext artifacts.
    pub provisional_artifact_count: u64,
    /// Total retained plaintext bytes across finalized artifacts.
    pub retained_plaintext_bytes: u64,
    /// Count of retained finalized artifacts pinned by at least one live project.
    pub pinned_artifact_count: u64,
    /// Retained plaintext bytes protected by live-project pins.
    pub pinned_plaintext_bytes: u64,
    /// Retained plaintext bytes currently unpinned and eligible for eviction.
    pub unpinned_evictable_bytes: u64,
    /// Total active live-project pin associations across retained finalized artifacts.
    pub active_project_pin_count: u64,
    /// Cumulative count of evicted unpinned plaintext artifacts.
    pub evicted_artifact_count: u64,
    /// Cumulative plaintext bytes reclaimed by eviction.
    pub evicted_plaintext_bytes: u64,
    /// Cumulative local CAS hit count.
    pub hit_count: u64,
    /// Cumulative local CAS miss count.
    pub miss_count: u64,
    /// Count of retained finalized artifacts currently pinned by two or more live projects.
    pub cross_project_shared_artifact_count: u64,
    /// Cumulative cross-project reuse count across distinct project pins.
    pub cross_project_reuse_count: u64,
    /// Count of currently active (non-lapsed) in-flight stage-key leases.
    pub in_flight_stage_key_count: usize,
    /// Count of settled stage-key records.
    pub settled_stage_key_count: usize,
    /// Optional visibility of the artifact matching `target_root_filter`.
    pub filtered_root_visibility: Option<CasCommitVisibility>,
    /// Active live-project pin set of the artifact matching `target_root_filter`.
    pub filtered_root_resolving_projects: BTreeSet<CasProjectPinId>,
}
