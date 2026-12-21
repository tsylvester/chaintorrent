//! Substitute map aliases, data-only call records, state snapshot, constructor/mutation parameters, and stateful [`PlatformPathsPortSubstitute`] struct for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{
    PlatformPathsCallBounds, PlatformPathsIdentifier, PlatformPathsInputForms,
    PlatformPathsMemberDeclaration, PlatformPathsPlanParameters, StoreRootKind,
};
use crate::error::{PlatformPathsFailedCapability, PlatformPathsRecoveryAction};
use crate::port::{DiscoveredPlatformPaths, IPlatformPathsPort};

use super::interface_contract::PlatformPathsPortContractDeps;
use super::interface_identifiers::{
    PlatformPathsOuterRefusalScenario, PlatformPathsSubstituteError,
    PlatformPathsSubstituteLayoutProfile, PlatformPathsSubstituteLayoutSelection,
    PlatformPathsSubstituteServiceState,
};

/// Ordered map of raw per-root directory path overrides keyed by [`StoreRootKind`] (`ST-02`).
pub type PlatformPathsRepointedRootOverrideMap = BTreeMap<StoreRootKind, String>;

/// Ordered map of outer-edge refusal port fixtures keyed by [`PlatformPathsOuterRefusalScenario`].
pub type PlatformPathsOuterRefusalFixtureMap =
    BTreeMap<PlatformPathsOuterRefusalScenario, Arc<dyn IPlatformPathsPort>>;

/// Direct two-arm return alias for [`PlatformPathsPortSubstitute::try_new`].
pub type PlatformPathsPortSubstituteReturn =
    Result<PlatformPathsPortSubstitute, PlatformPathsSubstituteError>;

/// Direct two-arm return alias for [`PlatformPathsPortSubstitute::set_repointed_store_roots`].
pub type SetRepointedStoreRootsReturn =
    Result<PlatformPathsRepointedRootOverrideMap, PlatformPathsSubstituteError>;

/// Direct two-arm return alias for [`PlatformPathsPortSubstitute::try_contract_deps_for_profile`].
pub type SubstituteContractDepsReturn =
    Result<PlatformPathsPortContractDeps, PlatformPathsSubstituteError>;

/// Non-secret, error-free call observation record retained in [`PlatformPathsPortSubstitute`]'s bounded history (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsSubstituteCallRecord {
    /// Narrowed non-`SagaRun` stage execution idempotency key passed to `IPlatformPathsPort::discover`.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Projected input-slot form descriptors passed to `IPlatformPathsPort::discover`.
    pub input_forms: PlatformPathsInputForms,
    /// Stage plan parameters passed to `IPlatformPathsPort::discover`.
    pub plan_parameters: PlatformPathsPlanParameters,
    /// Number of simulated host-lookup attempts executed (`0` when refused pre-decode; `>= 1` when host lookup ran).
    pub host_lookup_attempts: u8,
    /// Emitted six-root [`DiscoveredPlatformPaths`] bundle on success, or `None` on refusal.
    pub emitted_paths: Option<DiscoveredPlatformPaths>,
}

/// Owned point-in-time state snapshot projected from [`PlatformPathsPortSubstitute::snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsSubstituteStateSnapshot {
    /// Current mutable host-boundary service state.
    pub service_state: PlatformPathsSubstituteServiceState,
    /// Current raw repointed store-root path override map.
    pub repointed_store_roots: PlatformPathsRepointedRootOverrideMap,
    /// Total `IPlatformPathsPort::discover` invocations observed since construction or last `clear_recorded_calls`.
    pub total_discover_invocations: u64,
    /// Total simulated host-lookup attempts executed since construction or last `clear_recorded_calls`.
    pub total_host_lookup_attempts: u64,
    /// Bounded oldest-to-newest call history capped at [`super::MAX_SUBSTITUTE_RECORDED_CALLS`].
    pub recorded_calls: Vec<PlatformPathsSubstituteCallRecord>,
}

/// Pre-validated infallible constructor parameters for [`PlatformPathsPortSubstitute::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPlatformPathsPortSubstituteParams {
    /// Static member declaration fixing member identifier, path syntax, accepted forms, and retryable classes.
    pub declaration: PlatformPathsMemberDeclaration,
    /// Operational per-call deadline and retry bounds.
    pub call_bounds: PlatformPathsCallBounds,
    /// Syntax-aligned layout selector mapping `declaration.path_syntax()` without matching on `PlatformPathsIdentifier`.
    pub layout_selection: PlatformPathsSubstituteLayoutSelection,
    /// Explicit initial host-boundary service state.
    pub initial_service_state: PlatformPathsSubstituteServiceState,
}

/// Fallible boundary constructor parameters for [`PlatformPathsPortSubstitute::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortSubstituteConstructorParams {
    /// Static member declaration fixing member identifier, path syntax, accepted forms, and retryable classes.
    pub declaration: PlatformPathsMemberDeclaration,
    /// Operational per-call deadline and retry bounds.
    pub call_bounds: PlatformPathsCallBounds,
    /// Explicit OS directory layout profile whose `path_syntax()` must match `declaration.path_syntax()`.
    pub layout_profile: PlatformPathsSubstituteLayoutProfile,
    /// Explicit initial host-boundary service state.
    pub initial_service_state: PlatformPathsSubstituteServiceState,
    /// Initial per-root raw path overrides bounded to `0..=MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES` bytes each.
    pub initial_repointed_store_roots: PlatformPathsRepointedRootOverrideMap,
}

/// Parameter struct for [`PlatformPathsPortSubstitute::set_repointed_store_roots`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetRepointedStoreRootsParams {
    /// Replacement raw per-root path override map bounded to `0..=MAX_SUBSTITUTE_RAW_PATH_OVERRIDE_BYTES` bytes per entry.
    pub repointed_store_roots: PlatformPathsRepointedRootOverrideMap,
}

/// Parameter struct for [`PlatformPathsPortSubstitute::try_contract_deps_for_profile`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubstituteContractDepsParams {
    /// Target OS platform-paths family member identifier wired without matching on `PlatformPathsIdentifier`.
    pub member: PlatformPathsIdentifier,
    /// Directory layout profile determining `PathSyntaxKind` and synthesized directory trees.
    pub layout_profile: PlatformPathsSubstituteLayoutProfile,
    /// Retry-enabled operational call bounds (`max_retry_attempts >= 1` and non-empty `retryable_transient_failures`).
    pub call_bounds: PlatformPathsCallBounds,
}

/// Internal two-arm unit validation return alias for repointed override checks.
pub(super) type InternalSubstituteUnitReturn = Result<(), PlatformPathsSubstituteError>;

/// Internal named pairing of a [`StoreRootKind`] slot and its synthesized directory path string.
pub(super) struct SynthesizedStoreRootPath {
    pub(super) store_root: StoreRootKind,
    pub(super) directory_path: String,
}

/// Internal fixed six-slot array of synthesized [`StoreRootKind`] directory paths.
pub(super) type SynthesizedSixRootPaths = [SynthesizedStoreRootPath; 6];

/// Internal named capability and recovery-action classification for pre-decode composition refusals.
pub(super) struct ClassifiedCompositionRefusal {
    pub(super) failed_capability: PlatformPathsFailedCapability,
    pub(super) recovery_action: PlatformPathsRecoveryAction,
}

/// Internal mutex-protected mutable state owned by [`PlatformPathsPortSubstitute`].
pub(super) struct SubstituteMutableState {
    pub(super) service_state: PlatformPathsSubstituteServiceState,
    pub(super) repointed_store_roots: PlatformPathsRepointedRootOverrideMap,
    pub(super) total_discover_invocations: u64,
    pub(super) total_host_lookup_attempts: u64,
    pub(super) recorded_calls: VecDeque<PlatformPathsSubstituteCallRecord>,
}

/// Stateful in-memory `test-support` [`IPlatformPathsPort`] substitute across Linux, macOS, and Windows directory layouts (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-SUBSTITUTE-FROM-VALIDATED-AND-INSPECT, BRANCH-DISCOVER-SIX-STORE-ROOTS-HEALTHY-OR-RECOVERED-SUCCESS
/// // Contract: PlatformPathsPortSubstitute::from_validated aligns layout syntax automatically and discovers six pairwise non-coincident ST-02 store roots while recording the call in its snapshot.
/// // Arrange: a Linux POSIX PlatformPathsPortSubstitute in Healthy state and a matching POSIX discovery payload.
/// // Act: poll IPlatformPathsPort::discover once and inspect the returned DiscoveredPlatformPaths and substitute snapshot.
/// // Assert: member() is Linux, layout_profile() is LinuxXdgFhs, discover resolves to Ok with 6 distinct store roots, and snapshot records 1 invocation, 1 lookup attempt, and 1 recorded call.
/// use std::task::{Context, Poll, Waker};
/// use platform_paths_port::declaration::{PlatformPathsIdentifier, ST02_STORE_ROOT_COUNT};
/// use platform_paths_port::port::{
///     IPlatformPathsPort, build_platform_paths_port_params, build_platform_paths_port_payload,
/// };
/// use platform_paths_port::port_substitute::{
///     PlatformPathsPortSubstitute, PlatformPathsSubstituteLayoutProfile,
///     build_validated_platform_paths_port_substitute_params,
/// };
///
/// // Arrange
/// let substitute = PlatformPathsPortSubstitute::from_validated(
///     build_validated_platform_paths_port_substitute_params(Default::default()),
/// );
/// let params = build_platform_paths_port_params(Default::default());
/// let payload = build_platform_paths_port_payload(Default::default());
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut fut = substitute.discover(params, payload);
/// let polled = fut.as_mut().poll(&mut cx);
/// let snapshot = substitute.snapshot();
///
/// // Assert
/// assert_eq!(substitute.member(), PlatformPathsIdentifier::Linux);
/// assert_eq!(
///     substitute.layout_profile(),
///     PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs
/// );
/// assert!(matches!(
///     polled,
///     Poll::Ready(Ok(discovered)) if discovered.store_roots().len() == ST02_STORE_ROOT_COUNT
/// ));
/// assert_eq!(snapshot.total_discover_invocations, 1_u64);
/// assert_eq!(snapshot.total_host_lookup_attempts, 1_u64);
/// assert_eq!(snapshot.recorded_calls.len(), 1_usize);
/// ```
pub struct PlatformPathsPortSubstitute {
    pub(super) declaration: PlatformPathsMemberDeclaration,
    pub(super) call_bounds: PlatformPathsCallBounds,
    pub(super) layout_profile: PlatformPathsSubstituteLayoutProfile,
    pub(super) state: Mutex<SubstituteMutableState>,
}
