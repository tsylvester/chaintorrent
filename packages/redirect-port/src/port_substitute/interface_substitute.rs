//! Stateful in-memory [`RedirectPortSubstitute`], constructor parameters, control/baseline/drift/snapshot types, and internal single-mutex state structures for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, ObservedServiceSettlement,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, SingleUseCustodySlotForm,
};
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::merkle_commitment::{MerkleRoot, MerkleRootProduct};

use crate::declaration::{
    RedirectBackupSnapshot, RedirectLoopbackPort, RedirectMemberDeclaration, RedirectOutput,
    RedirectOutputSlotForms, RedirectPassthroughCount, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopedBinding, RedirectScopedBindingForm,
    RedirectSnapshotLifecycleState,
};
use crate::port::RedirectSettlementObservation;
use crate::reconcile::ValidatedRedirectBindingParts;

use super::interface_contract::RedirectPortSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::RedirectSubstituteState;

pub(super) type InternalInvokeReturn = Result<RedirectOutput, Box<crate::error::RedirectError>>;
pub(super) type InternalObserveReturn =
    Result<RedirectSettlementObservation, Box<crate::error::RedirectError>>;

pub(super) struct SimulatedHostConfigEntry {
    pub(super) present: bool,
    pub(super) current_config_root: Option<MerkleRoot>,
    pub(super) preserved_passthrough_count: RedirectPassthroughCount,
    pub(super) active_lifecycle_state: Option<RedirectSnapshotLifecycleState>,
    pub(super) active_loopback_port: Option<RedirectLoopbackPort>,
    pub(super) drifted_externally: bool,
}

#[derive(Clone)]
pub(super) struct RecordedExecutionInputs {
    pub(super) expected_output_forms: RedirectOutputSlotForms,
    pub(super) custodied_input_slots: Vec<SingleUseCustodySlotForm>,
    pub(super) authorizing_principal: PrincipalId,
    pub(super) scoped_binding: RedirectScopedBinding,
    pub(super) target_binding: ValidatedRedirectBindingParts,
    pub(super) loopback_port: RedirectLoopbackPort,
    pub(super) prior_snapshot: Option<RedirectBackupSnapshot>,
}

pub(super) enum RecordedExecutionOutcome {
    InFlightUnapplied,
    Committed(Box<RedirectOutput>),
    ObservedServiceState(Box<ObservedServiceSettlement>),
}

pub(super) struct RecordedHostExecution {
    pub(super) highest_fencing_token: FencingToken,
    pub(super) inputs: RecordedExecutionInputs,
    pub(super) outcome: RecordedExecutionOutcome,
}

#[derive(Clone)]
pub(super) struct CachedReclaimedContext {
    pub(super) expected_output_forms: RedirectOutputSlotForms,
    pub(super) authorizing_principal: PrincipalId,
    pub(super) scoped_binding: RedirectScopedBinding,
    pub(super) target_binding: ValidatedRedirectBindingParts,
    pub(super) loopback_port: RedirectLoopbackPort,
    pub(super) prior_snapshot: Option<RedirectBackupSnapshot>,
}

pub(super) struct SubstituteHostState {
    pub(super) active_state: RedirectSubstituteState,
    pub(super) current_unix_millis: u64,
    pub(super) host_configs: BTreeMap<ValidatedRedirectBindingParts, SimulatedHostConfigEntry>,
    pub(super) host_executions: BTreeMap<ExecutionStageIdempotencyKey, RecordedHostExecution>,
    pub(super) pending_reclaimed_contexts:
        BTreeMap<(ExecutionStageIdempotencyKey, FencingToken), CachedReclaimedContext>,
}

/// Constructor parameters for [`RedirectPortSubstitute::try_new`] validating initial virtual clock, `32`-byte `DerivedKeyMaterial` digest key, and registered durable store member.
#[derive(Clone)]
pub struct RedirectPortSubstituteConstructorParams {
    /// `compensable` redirect member capability, scope, policy, and finality declaration.
    pub declaration: RedirectMemberDeclaration,
    /// Initial explicit outer-edge refusal, drift, crash, or healthy operational state.
    pub initial_state: RedirectSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::DerivedKeyMaterial` (`MemoryOnly`) key deriving input fingerprints and deterministic config roots.
    pub digest_key: SecretWrapper,
    /// Registered durable idempotency-store collaborator map backing lease custody and outcome replay.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Target durable idempotency-store member identifier present in `idempotency_store.members`.
    pub store_member: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority namespace, timing policy, tables, and operations for store calls.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Optional attached [`IdempotencyStorePortSubstitute`] whose virtual clock advances atomically alongside this substitute.
    pub backing_store_substitute: Option<IdempotencyStorePortSubstitute>,
}

/// Infallible constructor parameters for [`RedirectPortSubstitute::from_subject_factory`] reusing an already-validated [`RedirectPortSubstituteSubjectFactory`].
#[derive(Clone)]
pub struct RedirectSubstituteFromFactoryParams {
    /// Already-validated [`RedirectPortSubstituteSubjectFactory`] supplying declarations, keys, and store plan parameters.
    pub factory: RedirectPortSubstituteSubjectFactory,
    /// Initial explicit outer-edge refusal, drift, crash, or healthy operational state.
    pub initial_state: RedirectSubstituteState,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
}

/// Stateful in-memory [`crate::port::IRedirectPort`] substitute simulating pre-existing and absent host configurations, passthrough preservation, external config drift, crash states, and durable store custody (`SI-07`, `IC-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-SUBSTITUTE-TRY-NEW-AND-FROM-FACTORY-VALID, BRANCH-SUBSTITUTE-TRANSITION-STATE, BRANCH-SUBSTITUTE-ADVANCE-CLOCK-VALID, BRANCH-SUBSTITUTE-INSPECT-SNAPSHOT
/// // Contract: RedirectPortSubstitute constructs cleanly via try_new, transitions states, advances virtual time without wall-clock sleeps, and renders secret-free Debug and snapshots.
/// // Arrange: valid RedirectPortSubstituteConstructorParams initialized at 1_700_000_000_000ms.
/// // Act: construct via try_new, transition to ConfigDriftDetected, advance virtual clock by 500ms, inspect snapshot, and format Debug.
/// // Assert: active_state is ConfigDriftDetected, current_unix_millis advanced to 1_700_000_000_500, and Debug omits raw digest key bytes.
/// use redirect_port::port_substitute::{
///     AdvanceRedirectSubstituteClockParamsOverrides, AdvanceRedirectSubstituteClockPayloadOverrides,
///     InspectRedirectSubstituteSnapshotParamsOverrides,
///     InspectRedirectSubstituteSnapshotPayloadOverrides, RedirectPortSubstitute,
///     RedirectPortSubstituteConstructorParamsOverrides, RedirectSubstituteState,
///     TransitionRedirectSubstituteStateParamsOverrides,
///     TransitionRedirectSubstituteStatePayloadOverrides,
///     build_advance_redirect_substitute_clock_params,
///     build_advance_redirect_substitute_clock_payload,
///     build_inspect_redirect_substitute_snapshot_params,
///     build_inspect_redirect_substitute_snapshot_payload,
///     build_redirect_port_substitute_constructor_params,
///     build_transition_redirect_substitute_state_params,
///     build_transition_redirect_substitute_state_payload,
/// };
///
/// // Arrange
/// let params = build_redirect_port_substitute_constructor_params(
///     RedirectPortSubstituteConstructorParamsOverrides {
///         initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let substitute = RedirectPortSubstitute::try_new(params)?;
/// let transitioned = substitute.transition_service_state(
///     build_transition_redirect_substitute_state_params(
///         TransitionRedirectSubstituteStateParamsOverrides {
///             target_state: Some(RedirectSubstituteState::ConfigDriftDetected),
///         },
///     ),
///     build_transition_redirect_substitute_state_payload(
///         TransitionRedirectSubstituteStatePayloadOverrides,
///     ),
/// );
/// let advanced = substitute.advance_virtual_clock(
///     build_advance_redirect_substitute_clock_params(
///         AdvanceRedirectSubstituteClockParamsOverrides {
///             delta_millis: Some(500),
///         },
///     ),
///     build_advance_redirect_substitute_clock_payload(
///         AdvanceRedirectSubstituteClockPayloadOverrides,
///     ),
/// )?;
/// let snapshot = substitute.inspect_snapshot(
///     build_inspect_redirect_substitute_snapshot_params(
///         InspectRedirectSubstituteSnapshotParamsOverrides::default(),
///     ),
///     build_inspect_redirect_substitute_snapshot_payload(
///         InspectRedirectSubstituteSnapshotPayloadOverrides,
///     ),
/// );
/// let debug_text = format!("{substitute:?}");
///
/// // Assert
/// assert_eq!(transitioned.previous_state, RedirectSubstituteState::Healthy);
/// assert_eq!(
///     transitioned.active_state,
///     RedirectSubstituteState::ConfigDriftDetected
/// );
/// assert_eq!(advanced.current_unix_millis, 1_700_000_000_500);
/// assert_eq!(snapshot.active_state, RedirectSubstituteState::ConfigDriftDetected);
/// assert_eq!(snapshot.current_unix_millis, 1_700_000_000_500);
/// assert!(debug_text.contains("RedirectPortSubstitute"));
/// assert!(debug_text.contains("config_drift_detected"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct RedirectPortSubstitute {
    pub(super) declaration: RedirectMemberDeclaration,
    pub(super) digest_key: SecretWrapper,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_member: IdempotencyStoreIdentifier,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) backing_store_substitute: Option<IdempotencyStorePortSubstitute>,
    pub(super) shared_state: Arc<Mutex<SubstituteHostState>>,
}

/// Control parameters for [`RedirectPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionRedirectSubstituteStateParams {
    /// Target [`RedirectSubstituteState`] active for subsequent calls.
    pub target_state: RedirectSubstituteState,
}

/// Fieldless invocation payload for [`RedirectPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionRedirectSubstituteStatePayload;

/// State transition outcome returned by [`RedirectPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectSubstituteStateTransitioned {
    /// Previous active [`RedirectSubstituteState`] before transition.
    pub previous_state: RedirectSubstituteState,
    /// Newly active [`RedirectSubstituteState`] after transition.
    pub active_state: RedirectSubstituteState,
}

/// Control parameters for [`RedirectPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceRedirectSubstituteClockParams {
    /// Virtual-clock advance delta in Unix milliseconds (`0..=u64::MAX`).
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`RedirectPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceRedirectSubstituteClockPayload;

/// Virtual-clock advance confirmation returned by [`RedirectPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectSubstituteClockAdvanced {
    /// Virtual-clock Unix timestamp in milliseconds before advancing.
    pub previous_unix_millis: u64,
    /// Virtual-clock Unix timestamp in milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameters for [`RedirectPortSubstitute::seed_host_config`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedRedirectHostConfigParams {
    /// Target redirect scope checked against `scoped_binding_form.scope()`.
    pub scope: RedirectScope,
    /// Expected closed scoped-binding form checked against `payload.scoped_binding`.
    pub scoped_binding_form: RedirectScopedBindingForm,
    /// Expected present host-configuration root form checked against `payload.prior_baseline`.
    pub prior_config_root_form: RedirectPresentRootForm,
}

/// Control payload for [`RedirectPortSubstitute::seed_host_config`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedRedirectHostConfigPayload {
    /// Runtime scoped binding identifying the target host configuration file.
    pub scoped_binding: RedirectScopedBinding,
    /// Pre-mutation host configuration baseline (`PriorAbsent` or `PriorPresent` with passthrough count).
    pub prior_baseline: RedirectPriorConfigBaseline,
}

/// Control parameters for [`RedirectPortSubstitute::simulate_config_drift`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimulateRedirectConfigDriftParams {
    /// Target redirect scope checked against `scoped_binding_form.scope()`.
    pub scope: RedirectScope,
    /// Expected closed scoped-binding form checked against `payload.scoped_binding`.
    pub scoped_binding_form: RedirectScopedBindingForm,
    /// Present host-configuration root form governing the derived drifted [`MerkleRootProduct`].
    pub drifted_root_form: RedirectPresentRootForm,
    /// Deterministic `32`-byte seed distinguishing drifted configuration commitments.
    pub drift_seed: [u8; 32],
}

/// Control payload for [`RedirectPortSubstitute::simulate_config_drift`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulateRedirectConfigDriftPayload {
    /// Runtime scoped binding identifying the target host configuration file.
    pub scoped_binding: RedirectScopedBinding,
    /// Optional replacement preserved passthrough rule count simulating external config edits.
    pub replacement_passthrough_count: Option<RedirectPassthroughCount>,
}

/// Secret-free diagnostic summary of one simulated host configuration target inside [`RedirectPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectSubstituteHostConfigSummary {
    /// Validated target `(scope, directory_root)` binding key.
    pub target_binding: ValidatedRedirectBindingParts,
    /// Whether a simulated host configuration file currently exists at `target_binding`.
    pub present: bool,
    /// Current simulated host configuration [`MerkleRoot`] when `present == true`.
    pub current_config_root: Option<MerkleRoot>,
    /// Preserved `@scope:registry` and private-registry passthrough count (`0..=256`).
    pub preserved_passthrough_count: RedirectPassthroughCount,
    /// Latest recorded redirect snapshot lifecycle state for `target_binding`, if any.
    pub active_lifecycle_state: Option<RedirectSnapshotLifecycleState>,
    /// Latest active loopback registry proxy port for `target_binding`, if any.
    pub active_loopback_port: Option<RedirectLoopbackPort>,
    /// Whether external configuration drift has occurred since the last redirect mutation.
    pub drifted_externally: bool,
}

/// Drift-injection confirmation returned by [`RedirectPortSubstitute::simulate_config_drift`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectSubstituteDriftInjected {
    /// Validated target `(scope, directory_root)` binding key where drift was injected.
    pub target_binding: ValidatedRedirectBindingParts,
    /// Deterministic distinct non-zero drifted [`MerkleRootProduct`] committed to the simulated host.
    pub drifted_config_root: MerkleRootProduct,
    /// Updated secret-free host configuration summary reflecting `drifted_externally = true`.
    pub summary: RedirectSubstituteHostConfigSummary,
}

/// Control parameters for [`RedirectPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectRedirectSubstituteSnapshotParams {
    /// Optional [`RedirectScope`] filter restricting projected `host_configs` entries.
    pub scope_filter: Option<RedirectScope>,
}

/// Fieldless invocation payload for [`RedirectPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectRedirectSubstituteSnapshotPayload;

/// Secret-free diagnostic snapshot returned by [`RedirectPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectSubstituteSnapshot {
    /// Redirect member capability declaration bound to the substitute.
    pub declaration: RedirectMemberDeclaration,
    /// Current active [`RedirectSubstituteState`].
    pub active_state: RedirectSubstituteState,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Projected simulated host configurations ordered deterministically by `ValidatedRedirectBindingParts`.
    pub host_configs: Vec<RedirectSubstituteHostConfigSummary>,
    /// Count of recorded host execution journal entries across all execution keys.
    pub recorded_execution_count: usize,
    /// Count of cached `UnappliedOnHost` reclaimed-execution contexts awaiting fenced `ResumeByKey`.
    pub reclaimed_context_count: usize,
}
