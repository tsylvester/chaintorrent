//! Public instrumentation and slot constants, closed adapter domain and health-state identifiers, diagnostic health snapshot, setup error, constructor params, and [`MacosFirewallAdapter`] handle for [`super`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallIdentifier,
    FirewallMemberDeclaration, FirewallPortRange, FirewallRuleSpec,
};
use firewall_port::reconcile::FirewallReconcileFingerprintContext;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, NamespacedStageKey,
};

use crate::settings::{MacosFirewallBackendMode, MacosFirewallSettings};

/// Fixed `tracing` target for all `adapter-firewall-macos/adapter` spans and events (`RO-04`, `RO-05@v2`).
pub const MACOS_FIREWALL_TELEMETRY_TARGET: &str = "adapter_firewall_macos::adapter";

/// Fixed `tracing` span name enclosing every [`firewall_port::port::IFirewallPort::invoke`] call (`RO-04`, `RO-05@v2`).
pub const MACOS_FIREWALL_SPAN_INVOKE: &str = "macos_firewall.invoke";

/// Fixed `tracing` outcome event name emitted inside [`MACOS_FIREWALL_SPAN_INVOKE`] on every success or error (`RO-04`, `RO-05@v2`).
pub const MACOS_FIREWALL_EVENT_OUTCOME: &str = "macos_firewall.invoke.outcome";

/// Fixed `tracing` event name emitted when `call_deadline_millis` elapses (`RO-04`, `RO-05@v2`).
pub const MACOS_FIREWALL_EVENT_DEADLINE_ELAPSED: &str = "macos_firewall.deadline_elapsed";

/// Fixed `tracing` event name emitted on each bounded read-only retry (`RO-04`, `RO-05@v2`).
pub const MACOS_FIREWALL_EVENT_RETRY: &str = "macos_firewall.retry";

/// Fixed `tracing` event name emitted when a port-envelope or explicit-span bound is reached (`RO-04`, `RO-05@v2`).
pub const MACOS_FIREWALL_EVENT_BOUND_REACHED: &str = "macos_firewall.bound_reached";

/// Fixed `tracing` event name emitted on live-lease contention, unsettled ambiguous lease custody, or reclaimed-lease execution (`RO-04`, `RO-05@v2`, `XA-03@v2`).
pub const MACOS_FIREWALL_EVENT_LEASE_STATE: &str = "macos_firewall.lease_state";

/// Canonical `InputFingerprintSlot` index for the [`FirewallRuleSpec`] keyed digest (`0_u16`).
pub const MACOS_FIREWALL_RULE_DIGEST_SLOT_INDEX: u16 = 0_u16;

/// Canonical `InputFingerprintSlot` index for the [`firewall_port::declaration::FirewallPresenceNonce`] keyed digest (`1_u16`).
pub const MACOS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX: u16 = 1_u16;

/// Closed identifier naming every closed-set domain in [`super`] for typed setup refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallAdapterDomain {
    /// Domain of [`MacosFirewallAdapterDomain`] itself (`1_u8`, `"domain"`).
    Domain,
    /// Domain of [`MacosFirewallAdapterHealthState`] (`2_u8`, `"health_state"`).
    HealthState,
}

/// Two-arm boundary admission return type for [`MacosFirewallAdapterDomain`].
pub type MacosFirewallAdapterDomainAdmissionReturn =
    Result<MacosFirewallAdapterDomain, MacosFirewallAdapterSetupError>;

/// Closed live macOS Application Firewall, `pf` anchor, and NAT port-mapping health classification (`RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: RO-05@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: MacosFirewallAdapterHealthState round-trips canonical snake-case spellings and nonzero wire codes, orders variants strictly in ALL/wire_code order, and refuses unknown names and 0_u8 with MacosFirewallAdapterDomain::HealthState.
/// // Arrange: MacosFirewallAdapterHealthState::DegradedPortMapping, unknown name "unknown_state", and reserved wire code 0_u8.
/// // Act: inspect name() and wire_code(), admit known name and code, and attempt admission of unknown name and 0_u8.
/// // Assert: DegradedPortMapping maps to "degraded_port_mapping" and 2_u8, known inputs round-trip cleanly, and invalid inputs fail with UnknownIdentifierName and UnknownWireCode for HealthState.
/// use adapter_firewall_macos::adapter::{
///     MacosFirewallAdapterDomain, MacosFirewallAdapterHealthState, MacosFirewallAdapterSetupError,
/// };
///
/// // Arrange
/// let state = MacosFirewallAdapterHealthState::DegradedPortMapping;
///
/// // Act
/// let spelling = state.name();
/// let code = state.wire_code();
/// let by_name = MacosFirewallAdapterHealthState::try_from_name(spelling)?;
/// let by_code = MacosFirewallAdapterHealthState::try_from_wire_code(code)?;
/// let bad_name = MacosFirewallAdapterHealthState::try_from_name("unknown_state");
/// let zero_code = MacosFirewallAdapterHealthState::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(spelling, "degraded_port_mapping");
/// assert_eq!(code, 2_u8);
/// assert_eq!(by_name, MacosFirewallAdapterHealthState::DegradedPortMapping);
/// assert_eq!(by_code, MacosFirewallAdapterHealthState::DegradedPortMapping);
/// assert_eq!(
///     bad_name,
///     Err(MacosFirewallAdapterSetupError::UnknownIdentifierName {
///         domain: MacosFirewallAdapterDomain::HealthState,
///         unrecognized_name: "unknown_state".to_owned(),
///     })
/// );
/// assert_eq!(
///     zero_code,
///     Err(MacosFirewallAdapterSetupError::UnknownWireCode {
///         domain: MacosFirewallAdapterDomain::HealthState,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), MacosFirewallAdapterSetupError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacosFirewallAdapterHealthState {
    /// macOS firewall backend and NAT port mapping are operating normally (`1_u8`, `"ready"`).
    Ready,
    /// Host firewall rules are active while automatic NAT port mapping fell back (`2_u8`, `"degraded_port_mapping"`).
    DegradedPortMapping,
    /// macOS firewall backend is currently unavailable (`3_u8`, `"unavailable"`).
    Unavailable,
}

/// Two-arm boundary admission return type for [`MacosFirewallAdapterHealthState`].
pub type MacosFirewallAdapterHealthStateAdmissionReturn =
    Result<MacosFirewallAdapterHealthState, MacosFirewallAdapterSetupError>;

/// Secret-free diagnostic health snapshot projected by [`MacosFirewallAdapter::health_snapshot`] (`RO-05@v2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacosFirewallAdapterHealthSnapshot {
    /// Fixed macOS platform identifier ([`crate::declaration::MACOS_FIREWALL_DECLARATION_IDENTIFIER`]).
    pub platform: FirewallIdentifier,
    /// Configured macOS firewall backend posture.
    pub backend_mode: MacosFirewallBackendMode,
    /// Current live health classification of the adapter.
    pub health_state: MacosFirewallAdapterHealthState,
    /// Admitted unprivileged host listening-port envelope.
    pub admitted_port_envelope: FirewallPortRange,
    /// Configured per-call deadline in milliseconds.
    pub call_deadline_millis: u64,
    /// Configured maximum bounded read-only retry attempts.
    pub max_retry_attempts: u8,
}

/// Uniquely owned thread-safe setup and closed-set admission error for [`super`] (`< 128` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacosFirewallAdapterSetupError {
    /// Upstream `firewall-port/declaration` error (`std::error::Error::source` returns `Some(inner)`).
    FirewallDeclaration(FirewallDeclarationError),
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed-set domain.
        domain: MacosFirewallAdapterDomain,
        /// Unrecognized candidate spelling.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed identifier variant in `domain` (including `0_u8`).
    UnknownWireCode {
        /// Target closed-set domain.
        domain: MacosFirewallAdapterDomain,
        /// Unrecognized candidate wire code.
        wire_code: u8,
    },
    /// Collaborator `idempotency_store.members` map contained zero registered members.
    EmptyIdempotencyStoreMembers,
    /// Collaborator `idempotency_store.members` did not register `identifier` with matching declaration identity.
    UnregisteredIdempotencyStoreMember {
        /// Missing or mismatched store adapter identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Required durable store table was absent from store plan parameters or declaration capabilities.
    MissingRequiredStoreTable {
        /// Missing required table kind.
        required_table: IdempotencyRecordTableKind,
    },
    /// Required durable store operation was absent from store plan parameters or declaration capabilities.
    MissingRequiredStoreOperation {
        /// Missing required operation kind.
        required_operation: IdempotencyStoreOperationKind,
    },
    /// Supplied `initial_call_started_at_unix_millis` was below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroCallStartTimestamp,
}

/// Fallible constructor parameters for [`MacosFirewallAdapter::try_new`].
#[derive(Clone)]
pub struct MacosFirewallAdapterConstructorParams {
    /// Validated macOS firewall adapter settings value object from [`crate::settings`].
    pub settings: MacosFirewallSettings,
    /// Durable `idempotency-store-port` collaborator registry backing `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Selected durable idempotency-store adapter identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority durable idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Validated `KMAC256` fingerprinting context for input-fingerprint and custody verification.
    pub fingerprint_context: FirewallReconcileFingerprintContext,
    /// Initial monotonic logical call-start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_call_started_at_unix_millis: u64,
}

/// Two-arm construction return type for [`MacosFirewallAdapter::try_new`].
pub type MacosFirewallAdapterTryNewReturn =
    Result<MacosFirewallAdapter, MacosFirewallAdapterSetupError>;

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MacosHarnessBehavior {
    Healthy,
    PortMappingUnavailable,
    ConsentDenied,
    PrivilegeRequired,
    AnchorUnavailable,
    #[cfg(test)]
    TransientQueryFailures {
        remaining: u8,
    },
    #[cfg(test)]
    QueryExceedsDeadline,
    #[cfg(test)]
    PreEffectMutationExceedsDeadline,
    AmbiguousAfterLeaseBeforeMutation,
    AmbiguousAfterHostMutationBeforeSettlement,
    PostEffectRollbackFailed,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub(super) struct InMemoryMacosHostRule {
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) applied_status: firewall_port::declaration::FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: firewall_port::declaration::FirewallInterfaceTarget,
    pub(super) port_mapping_status: firewall_port::port::FirewallPortMappingStatus,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub(super) struct InMemoryMacosBackendState {
    pub(super) behavior: MacosHarnessBehavior,
    pub(super) host_rules:
        BTreeMap<firewall_port::declaration::FirewallRuleLabel, InMemoryMacosHostRule>,
    pub(super) observed_pf_tags: Vec<String>,
}

pub(super) struct MacosFirewallAdapterState {
    pub(super) staged_specs: BTreeMap<NamespacedStageKey, FirewallRuleSpec>,
    pub(super) staged_presence_forms: BTreeMap<NamespacedStageKey, FirewallActivePresenceForm>,
    pub(super) health_state: MacosFirewallAdapterHealthState,
    pub(super) current_call_started_at_unix_millis: u64,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) in_memory_backend: Option<InMemoryMacosBackendState>,
}

/// Validated `Send + Sync + 'static` macOS Application Firewall and `pf` `IFirewallPort` process-boundary adapter (`SI-19`, `ST-06`, `XA-03@v2`, `XA-04@v2`, `RO-04`, `RO-05@v2`).
#[derive(Clone)]
pub struct MacosFirewallAdapter {
    pub(super) settings: MacosFirewallSettings,
    pub(super) declaration: FirewallMemberDeclaration,
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) store_identifier: IdempotencyStoreIdentifier,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) fingerprint_context: FirewallReconcileFingerprintContext,
    pub(super) shared_state: Arc<Mutex<MacosFirewallAdapterState>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) handle_behavior_override: Option<MacosHarnessBehavior>,
}
