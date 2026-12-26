//! Stateful in-memory [`LifecyclePortSubstitute`], constructor parameters, control/clock/seeding/snapshot structs, and internal mutex-guarded host state for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::IdempotencyNamespace;
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;

use crate::declaration::{LifecycleCommandProduct, LifecycleMemberDeclaration};
use crate::reconcile::LifecycleFingerprintCheck;

use super::interface_contract::LifecycleSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::{
    LifecycleHostUnitKey, LifecycleSimulatedLockEntry, LifecycleSimulatedServiceEntry,
    LifecycleSubstituteInstanceId, LifecycleSubstituteState,
};

pub(super) type StagedCommandKey = (IdempotencyNamespace, ExecutionStageIdempotencyKey);

pub(super) struct SubstituteHostState {
    pub(super) active_state: LifecycleSubstituteState,
    pub(super) current_unix_millis: u64,
    pub(super) last_instance_id: LifecycleSubstituteInstanceId,
    pub(super) locks: BTreeMap<LifecycleHostUnitKey, LifecycleSimulatedLockEntry>,
    pub(super) services: BTreeMap<LifecycleHostUnitKey, LifecycleSimulatedServiceEntry>,
    pub(super) wedged_fault_unit: Option<LifecycleHostUnitKey>,
    pub(super) wedged_all_daemon_units: bool,
    pub(super) staged_commands: BTreeMap<StagedCommandKey, LifecycleCommandProduct>,
}

/// Fallible setup constructor parameters validated by [`LifecyclePortSubstitute::try_new`].
#[derive(Clone)]
pub struct LifecyclePortSubstituteConstructorParams {
    /// Static OS lifecycle member capability, scope, and finality declaration.
    pub declaration: LifecycleMemberDeclaration,
    /// Initial explicit outer-edge refusal, strict-prerequisite, crash, or healthy state.
    pub initial_state: LifecycleSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Configured supervisor IPC deadline ceiling in milliseconds (`MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`).
    pub configured_deadline_millis: u64,
    /// Registered durable `idempotency-store-port` member table backing lease custody and settlement.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Holder-scoped `idempotency-store-port` member identifier and least-authority plan parameters.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Optional linked [`IdempotencyStorePortSubstitute`] advanced in lockstep by `advance_virtual_clock`.
    pub store_clock_substitute: Option<IdempotencyStorePortSubstitute>,
    /// Secret-keyed `KMAC256` fingerprinting parameters validated for key and context bounds.
    pub fingerprint_check: LifecycleFingerprintCheck,
}

/// Infallible constructor parameters for [`LifecyclePortSubstitute::from_subject_factory`] reusing an already-validated [`LifecycleSubstituteSubjectFactory`].
#[derive(Clone, PartialEq, Eq)]
pub struct LifecycleSubstituteFromFactoryParams {
    /// Already-validated [`LifecycleSubstituteSubjectFactory`] supplying declaration, store factory/plan, deadline ceiling, and fingerprint check.
    pub factory: LifecycleSubstituteSubjectFactory,
    /// Initial explicit outer-edge refusal, strict-prerequisite, crash, or healthy state.
    pub initial_state: LifecycleSubstituteState,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
}

/// Stateful in-memory [`crate::port::ILifecyclePort`] substitute simulating single-instance lock contention, daemon service transitions, outer-edge refusals, and crash-interrupted durable `idempotency-store-port` lease custody.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-SETUP-VALID, BRANCH-SPAWN-PEER-INSTANCE-SUCCESS, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-INSPECT-SNAPSHOT
/// // Contract: LifecyclePortSubstitute initializes via try_new, spawns a competing peer handle sharing the host kernel, transitions state, advances its virtual clock, and exposes a secret-free snapshot.
/// // Arrange: default validated LifecyclePortSubstituteConstructorParams at DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.
/// // Act: construct primary substitute, spawn peer instance, transition to PreCustodyPrivilegeRefused, advance virtual clock by 1_500 ms, and inspect snapshot.
/// // Assert: primary instance_id is 1, peer instance_id is 2, snapshot observes PreCustodyPrivilegeRefused and current_unix_millis + 1_500.
/// use lifecycle_port::port_substitute::{
///     AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
///     DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, InspectLifecycleSubstituteSnapshotParams,
///     InspectLifecycleSubstituteSnapshotPayload, LifecyclePortSubstitute,
///     LifecyclePortSubstituteConstructorParamsOverrides, LifecycleSubstituteState,
///     SpawnLifecyclePeerInstanceParams, SpawnLifecyclePeerInstancePayload,
///     TransitionLifecycleSubstituteStateParams, TransitionLifecycleSubstituteStatePayload,
///     build_lifecycle_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let params = build_lifecycle_port_substitute_constructor_params(
///     LifecyclePortSubstituteConstructorParamsOverrides::default(),
/// );
///
/// // Act
/// let primary = LifecyclePortSubstitute::try_new(params)?;
/// let peer = primary.spawn_peer_instance(
///     SpawnLifecyclePeerInstanceParams,
///     SpawnLifecyclePeerInstancePayload,
/// )?;
/// let transitioned = primary.transition_service_state(
///     TransitionLifecycleSubstituteStateParams {
///         target_state: LifecycleSubstituteState::PreCustodyPrivilegeRefused,
///     },
///     TransitionLifecycleSubstituteStatePayload,
/// );
/// let advanced = primary.advance_virtual_clock(
///     AdvanceLifecycleSubstituteClockParams { delta_millis: 1_500 },
///     AdvanceLifecycleSubstituteClockPayload,
/// )?;
/// let snap = peer.inspect_snapshot(
///     InspectLifecycleSubstituteSnapshotParams {
///         include_expired_locks: false,
///     },
///     InspectLifecycleSubstituteSnapshotPayload,
/// );
///
/// // Assert
/// assert_eq!(primary.instance_id().get(), 1);
/// assert_eq!(peer.instance_id().get(), 2);
/// assert_eq!(transitioned.previous_state, LifecycleSubstituteState::Healthy);
/// assert_eq!(
///     transitioned.active_state,
///     LifecycleSubstituteState::PreCustodyPrivilegeRefused
/// );
/// assert_eq!(
///     advanced.current_unix_millis,
///     DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS + 1_500
/// );
/// assert_eq!(snap.instance_id.get(), 2);
/// assert_eq!(
///     snap.active_state,
///     LifecycleSubstituteState::PreCustodyPrivilegeRefused
/// );
/// assert_eq!(
///     snap.current_unix_millis,
///     DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS + 1_500
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct LifecyclePortSubstitute {
    pub(super) instance_id: LifecycleSubstituteInstanceId,
    pub(super) declaration: LifecycleMemberDeclaration,
    pub(super) configured_deadline_millis: u64,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_call_params: IdempotencyStoreCallParams,
    pub(super) store_clock_substitute: Option<IdempotencyStorePortSubstitute>,
    pub(super) fingerprint_check: LifecycleFingerprintCheck,
    pub(super) shared_state: Arc<Mutex<SubstituteHostState>>,
}

/// Fieldless control parameter struct for [`LifecyclePortSubstitute::spawn_peer_instance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnLifecyclePeerInstanceParams;

/// Fieldless invocation payload struct for [`LifecyclePortSubstitute::spawn_peer_instance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnLifecyclePeerInstancePayload;

/// Control parameter struct for [`LifecyclePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionLifecycleSubstituteStateParams {
    /// Target [`LifecycleSubstituteState`] active for subsequent port calls.
    pub target_state: LifecycleSubstituteState,
}

/// Fieldless invocation payload struct for [`LifecyclePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionLifecycleSubstituteStatePayload;

/// Transition summary returned by [`LifecyclePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteStateTransitioned {
    /// Previous active [`LifecycleSubstituteState`] prior to the transition.
    pub previous_state: LifecycleSubstituteState,
    /// Newly active [`LifecycleSubstituteState`] after the transition.
    pub active_state: LifecycleSubstituteState,
}

/// Control parameter struct for [`LifecyclePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleSubstituteClockParams {
    /// Virtual-clock advance delta in Unix milliseconds (`0..=u64::MAX`).
    pub delta_millis: u64,
}

/// Fieldless invocation payload struct for [`LifecyclePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleSubstituteClockPayload;

/// Clock-advance confirmation returned by [`LifecyclePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleSubstituteClockAdvanced {
    /// Virtual-clock timestamp in Unix milliseconds prior to advancing.
    pub previous_unix_millis: u64,
    /// Updated virtual-clock timestamp in Unix milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameter struct for [`LifecyclePortSubstitute::seed_host_lock_state`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedLifecycleLockStateParams {
    /// Totally ordered host-unit key targeted in the simulated lock table.
    pub unit_key: LifecycleHostUnitKey,
}

/// Invocation payload struct for [`LifecyclePortSubstitute::seed_host_lock_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedLifecycleLockStatePayload {
    /// Optional replacement [`LifecycleSimulatedLockEntry`] (`None` removes the entry).
    pub entry: Option<LifecycleSimulatedLockEntry>,
}

/// Seeding outcome returned by [`LifecyclePortSubstitute::seed_host_lock_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleLockStateSeeded {
    /// Host-unit key updated or removed in the simulated lock table.
    pub unit_key: LifecycleHostUnitKey,
    /// Previous [`LifecycleSimulatedLockEntry`] replaced or removed, if any.
    pub previous_entry: Option<LifecycleSimulatedLockEntry>,
}

/// Control parameter struct for [`LifecyclePortSubstitute::seed_host_service_state`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedLifecycleServiceStateParams {
    /// Totally ordered host-unit key targeted in the simulated daemon service table.
    pub unit_key: LifecycleHostUnitKey,
}

/// Invocation payload struct for [`LifecyclePortSubstitute::seed_host_service_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedLifecycleServiceStatePayload {
    /// Optional replacement [`LifecycleSimulatedServiceEntry`] (`None` removes the entry).
    pub entry: Option<LifecycleSimulatedServiceEntry>,
}

/// Seeding outcome returned by [`LifecyclePortSubstitute::seed_host_service_state`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleServiceStateSeeded {
    /// Host-unit key updated or removed in the simulated daemon service table.
    pub unit_key: LifecycleHostUnitKey,
    /// Previous [`LifecycleSimulatedServiceEntry`] replaced or removed, if any.
    pub previous_entry: Option<LifecycleSimulatedServiceEntry>,
}

/// Control parameter struct for [`LifecyclePortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectLifecycleSubstituteSnapshotParams {
    /// When `true`, includes expired locks in `active_lock_count`; when `false`, counts strictly live locks.
    pub include_expired_locks: bool,
}

/// Fieldless invocation payload struct for [`LifecyclePortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectLifecycleSubstituteSnapshotPayload;
