//! Stateful in-memory [`FirewallPortSubstitute`], constructor parameters, control/handle/clock/seeding/staging/snapshot structs, and internal mutex-guarded storage types for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStorePlanParams, NamespacedStageKey,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    FirewallActivePresenceForm, FirewallInterfaceTarget, FirewallMemberDeclaration,
    FirewallPortRange, FirewallRuleAppliedStatus, FirewallRuleFormDescriptor, FirewallRuleLabel,
    FirewallRuleSpec,
};
use crate::port::FirewallPortMappingStatus;
use crate::reconcile::FirewallReconcileFingerprintContext;

use super::interface_contract::FirewallSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::FirewallSubstituteState;

pub(super) struct StoredFirewallHostRule {
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
    pub(super) settled_fencing_token: Option<FencingToken>,
}

pub(super) struct SubstituteFirewallState {
    pub(super) shared_active_state: FirewallSubstituteState,
    pub(super) current_unix_millis: u64,
    pub(super) host_rules: BTreeMap<FirewallRuleLabel, StoredFirewallHostRule>,
    pub(super) staged_specs: BTreeMap<NamespacedStageKey, FirewallRuleSpec>,
    pub(super) staged_presence_forms: BTreeMap<NamespacedStageKey, FirewallActivePresenceForm>,
}

/// Fallible constructor parameters for [`FirewallPortSubstitute::try_new`] validating initial clock and `idempotency-store-port` registry permissions.
#[derive(Clone)]
pub struct FirewallPortSubstituteConstructorParams {
    /// Member declaration governing accepted slot forms, port bounds, finality modes, and refusal posture.
    pub declaration: FirewallMemberDeclaration,
    /// Durable idempotency-store collaborator map backing lease acquisition, renewal, and settlement.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Target durable idempotency-store adapter identifier registered in `idempotency_store`.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority durable idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Validated `KMAC256` fingerprinting context binding input-fingerprint computation.
    pub fingerprint_context: FirewallReconcileFingerprintContext,
    /// Initial explicit outer-edge refusal, fallback, crash, or healthy operational state.
    pub initial_state: FirewallSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Infallible constructor parameters for [`FirewallPortSubstitute::from_subject_factory`] reusing an already-validated [`FirewallSubstituteSubjectFactory`].
#[derive(Clone, PartialEq, Eq)]
pub struct FirewallSubstituteFromFactoryParams {
    /// Validated [`FirewallSubstituteSubjectFactory`] supplying declaration, store factory, plan, and fingerprint context.
    pub factory: FirewallSubstituteSubjectFactory,
    /// Initial explicit outer-edge refusal, fallback, crash, or healthy operational state.
    pub initial_state: FirewallSubstituteState,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
}

/// Stateful in-memory [`crate::port::IFirewallPort`] substitute coordinating explicit service states, virtual time, host rule tables, and lease-fenced `idempotency-store-port` custody (`SI-19`, `ST-06`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY, BRANCH-HANDLE-STATE-OVERRIDE-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-SEED-OR-STAGE-RULE-VALID-AND-SNAPSHOT
/// // Contract: FirewallPortSubstitute builds infallibly from FirewallSubstituteSubjectFactory, derives handle overrides over shared backing state, transitions service state, advances virtual time, and projects secret-free snapshots.
/// // Arrange: a validated FirewallSubstituteSubjectFactory and initial timestamp 1_700_000_000_000.
/// // Act: construct the substitute via from_subject_factory, derive a fault-pinned handle override, transition shared state to PortMappingGatewayUnavailable, advance virtual clock by 500ms, and inspect snapshot.
/// // Assert: derived handle sees its override state while sharing the updated virtual clock and shared_active_state.
/// use std::num::NonZeroU64;
/// use firewall_port::port_substitute::{
///     AdvanceFirewallSubstituteClockParams, AdvanceFirewallSubstituteClockPayload,
///     FirewallPortSubstitute, FirewallSubstituteFromFactoryParams, FirewallSubstituteState,
///     InspectFirewallSubstituteSnapshotParams, InspectFirewallSubstituteSnapshotPayload,
///     OverrideSubstituteHandleStateParams, OverrideSubstituteHandleStatePayload,
///     TransitionFirewallSubstituteStateParams, TransitionFirewallSubstituteStatePayload,
///     build_firewall_substitute_subject_factory,
/// };
///
/// // Arrange
/// let factory = build_firewall_substitute_subject_factory(Default::default());
/// let initial_unix_millis = factory.default_initial_nonzero_unix_millis();
///
/// // Act
/// let root = FirewallPortSubstitute::from_subject_factory(FirewallSubstituteFromFactoryParams {
///     factory,
///     initial_state: FirewallSubstituteState::Healthy,
///     initial_unix_millis,
/// });
/// let pinned = root.with_handle_state_override(
///     OverrideSubstituteHandleStateParams {
///         state_override: Some(FirewallSubstituteState::PrivilegeRefused),
///     },
///     OverrideSubstituteHandleStatePayload,
/// );
/// let transitioned = root.transition_service_state(
///     TransitionFirewallSubstituteStateParams {
///         target_state: FirewallSubstituteState::PortMappingGatewayUnavailable,
///     },
///     TransitionFirewallSubstituteStatePayload,
/// );
/// let advanced = root.advance_virtual_clock(
///     AdvanceFirewallSubstituteClockParams { delta_millis: 500 },
///     AdvanceFirewallSubstituteClockPayload,
/// )?;
/// let snapshot = pinned.inspect_snapshot(
///     InspectFirewallSubstituteSnapshotParams {
///         rule_label_filter: None,
///     },
///     InspectFirewallSubstituteSnapshotPayload,
/// );
///
/// // Assert
/// assert_eq!(transitioned.previous_state, FirewallSubstituteState::Healthy);
/// assert_eq!(
///     transitioned.active_state,
///     FirewallSubstituteState::PortMappingGatewayUnavailable
/// );
/// assert_eq!(
///     advanced.current_unix_millis,
///     initial_unix_millis.get().saturating_add(500)
/// );
/// assert_eq!(
///     snapshot.shared_active_state,
///     FirewallSubstituteState::PortMappingGatewayUnavailable
/// );
/// assert_eq!(
///     snapshot.handle_state_override,
///     Some(FirewallSubstituteState::PrivilegeRefused)
/// );
/// assert_eq!(snapshot.effective_state, FirewallSubstituteState::PrivilegeRefused);
/// assert_eq!(snapshot.current_unix_millis, advanced.current_unix_millis);
/// # Ok::<(), firewall_port::port_substitute::FirewallSubstituteControlError>(())
/// ```
#[derive(Clone)]
pub struct FirewallPortSubstitute {
    pub(super) declaration: FirewallMemberDeclaration,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_identifier: IdempotencyStoreIdentifier,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) fingerprint_context: FirewallReconcileFingerprintContext,
    pub(super) handle_state_override: Option<FirewallSubstituteState>,
    pub(super) shared_state: Arc<Mutex<SubstituteFirewallState>>,
}

/// Control parameters for [`FirewallPortSubstitute::with_handle_state_override`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverrideSubstituteHandleStateParams {
    /// Optional per-handle [`FirewallSubstituteState`] override superseding shared service state on this handle alone.
    pub state_override: Option<FirewallSubstituteState>,
}

/// Fieldless invocation payload for [`FirewallPortSubstitute::with_handle_state_override`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverrideSubstituteHandleStatePayload;

/// Control parameters for [`FirewallPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionFirewallSubstituteStateParams {
    /// Target shared [`FirewallSubstituteState`] active for subsequent calls without a handle override.
    pub target_state: FirewallSubstituteState,
}

/// Fieldless invocation payload for [`FirewallPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionFirewallSubstituteStatePayload;

/// State transition outcome returned by [`FirewallPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallSubstituteStateTransitioned {
    /// Previous shared [`FirewallSubstituteState`] before transition.
    pub previous_state: FirewallSubstituteState,
    /// Newly active shared [`FirewallSubstituteState`] after transition.
    pub active_state: FirewallSubstituteState,
}

/// Control parameters for [`FirewallPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceFirewallSubstituteClockParams {
    /// Deterministic virtual-clock advance delta in Unix milliseconds (`0..=u64::MAX`).
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`FirewallPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceFirewallSubstituteClockPayload;

/// Virtual-clock advance confirmation returned by [`FirewallPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallSubstituteClockAdvanced {
    /// Virtual-clock Unix timestamp in milliseconds before advancing.
    pub previous_unix_millis: u64,
    /// Virtual-clock Unix timestamp in milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameters for [`FirewallPortSubstitute::seed_host_rule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedFirewallHostRuleParams {
    /// Target host firewall rule applied status (`Absent` clears any stored entry).
    pub applied_status: FirewallRuleAppliedStatus,
    /// Target gateway NAT port-mapping status consistent with `(rule_spec, applied_status)`.
    pub port_mapping_status: FirewallPortMappingStatus,
    /// Optional authoritative settlement [`FencingToken`] associated with the seeded rule.
    pub settled_fencing_token: Option<FencingToken>,
}

/// Rule-projection payload for [`FirewallPortSubstitute::seed_host_rule`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedFirewallHostRulePayload {
    /// Validated host firewall rule specification governing platform, label, and authorizing principal.
    pub rule_spec: FirewallRuleSpec,
    /// Effective listening-port range applied on the simulated host firewall.
    pub effective_port_range: FirewallPortRange,
    /// Effective network interface binding target applied on the simulated host firewall.
    pub effective_interface_target: FirewallInterfaceTarget,
}

/// Control parameters for [`FirewallPortSubstitute::stage_in_flight_spec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageFirewallInFlightSpecParams {
    /// Narrowed non-`SagaRun` execution idempotency key indexing the staged specification.
    pub execution_key: ExecutionStageIdempotencyKey,
}

/// Payload for [`FirewallPortSubstitute::stage_in_flight_spec`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageFirewallInFlightSpecPayload {
    /// Validated host firewall rule specification staged for direct `ReclaimedLease` reconciliation.
    pub rule_spec: FirewallRuleSpec,
}

/// Control parameters for [`FirewallPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectFirewallSubstituteSnapshotParams {
    /// Optional [`FirewallRuleLabel`] filter restricting projected rule snapshots to one rule.
    pub rule_label_filter: Option<FirewallRuleLabel>,
}

/// Fieldless invocation payload for [`FirewallPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectFirewallSubstituteSnapshotPayload;

/// Secret-free diagnostic rule projection carrying [`PrincipalIdFormDescriptor`] alone with zero raw principal, secret, or nonce bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallSubstituteRuleSnapshot {
    /// Owned host firewall rule label.
    pub rule_label: FirewallRuleLabel,
    /// Closed rule form descriptor governing the stored rule.
    pub rule_form: FirewallRuleFormDescriptor,
    /// Current simulated host firewall rule applied status.
    pub applied_status: FirewallRuleAppliedStatus,
    /// Effective host listening-port range.
    pub effective_port_range: FirewallPortRange,
    /// Effective host network interface binding target.
    pub effective_interface_target: FirewallInterfaceTarget,
    /// Current gateway NAT port-mapping status.
    pub port_mapping_status: FirewallPortMappingStatus,
    /// Form descriptor of the authorizing principal (zero raw principal bytes).
    pub principal_form: PrincipalIdFormDescriptor,
    /// Optional authoritative settlement [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Secret-free diagnostic state snapshot returned by [`FirewallPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallSubstituteSnapshot {
    /// Member capability declaration bound to the substitute.
    pub declaration: FirewallMemberDeclaration,
    /// Shared active [`FirewallSubstituteState`] across linked handles.
    pub shared_active_state: FirewallSubstituteState,
    /// Optional per-handle state override configured on this handle.
    pub handle_state_override: Option<FirewallSubstituteState>,
    /// Effective [`FirewallSubstituteState`] governing invocations on this handle.
    pub effective_state: FirewallSubstituteState,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Count of staged in-flight [`FirewallRuleSpec`] records awaiting resume or settlement.
    pub staged_spec_count: usize,
    /// Ordered secret-free snapshots of matching stored host firewall rules.
    pub rules: Vec<FirewallSubstituteRuleSnapshot>,
}
