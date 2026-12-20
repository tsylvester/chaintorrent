//! Stateful in-memory [`IdempotencyStorePortSubstitute`], constructor parameters, control/clock/snapshot structs, and internal mutex-guarded storage types for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm,
    IdempotencyStoreDeclaration, InFlightSagaLease, InFlightStageLease, InputFingerprintRecord,
    SagaRunProgressRecord, ServiceDeduplicationIdentity, SingleUseCustodySlotForm,
};
use crate::port::SettledOutputSlotClaimEntry;

use super::interface_contract::IdempotencyStoreSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::IdempotencyStoreSubstituteState;

pub(super) struct PersistedCustodySlot {
    pub(super) slot_index: u16,
    pub(super) slot_form: SingleUseCustodySlotForm,
    pub(super) encrypted_at_rest: bool,
    pub(super) nonce_counter: u64,
    pub(super) persisted_bytes: Vec<u8>,
}

pub(super) struct StoredInFlightStage {
    pub(super) lease: InFlightStageLease,
    pub(super) input_fingerprint: InputFingerprintRecord,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) custody_slots: Vec<PersistedCustodySlot>,
}

pub(super) struct StoredSettledStage {
    pub(super) outcome_record: IdempotencyOutcomeRecord,
    pub(super) retention_expires_at_unix_millis: u64,
    pub(super) output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
    pub(super) unclaimed_output_slots: BTreeMap<u16, PersistedCustodySlot>,
    pub(super) encrypted_multi_use_slot_count: u32,
}

pub(super) enum StoredStageRecord {
    InFlight(Box<StoredInFlightStage>),
    Settled(Box<StoredSettledStage>),
}

pub(super) enum StoredSagaRecord {
    InFlight(Box<InFlightSagaLease>),
    Terminal {
        progress_record: Box<SagaRunProgressRecord>,
        retention_expires_at_unix_millis: u64,
    },
}

pub(super) type StageRecordNamespaceMap = BTreeMap<StageIdempotencyKey, StoredStageRecord>;

pub(super) type SagaRecordNamespaceMap = BTreeMap<StageIdempotencyKey, StoredSagaRecord>;

pub(super) struct SubstituteStoreState {
    pub(super) active_state: IdempotencyStoreSubstituteState,
    pub(super) current_unix_millis: u64,
    pub(super) next_cipher_nonce: u64,
    pub(super) active_encrypted_custody_slot_count: u32,
    pub(super) erased_encrypted_custody_slot_count: u32,
    pub(super) stage_records: BTreeMap<IdempotencyNamespace, StageRecordNamespaceMap>,
    pub(super) saga_records: BTreeMap<IdempotencyNamespace, SagaRecordNamespaceMap>,
}

/// Constructor parameters for [`IdempotencyStorePortSubstitute::try_new`] validating initial virtual clock and `32`-byte `WrappingKey` material.
#[derive(Clone, PartialEq, Eq)]
pub struct IdempotencyStorePortSubstituteConstructorParams {
    /// Member capability, table, operation, version, timing, and slot bound declaration.
    pub declaration: IdempotencyStoreDeclaration,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: IdempotencyStoreSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating and encrypting at-rest custody slots.
    pub wrapping_key: SecretWrapper,
    /// Optional least-authority holder namespace confining every port invocation on this handle.
    pub confined_namespace: Option<IdempotencyNamespace>,
}

/// Infallible constructor parameters for [`IdempotencyStorePortSubstitute::from_subject_factory`] reusing an already-validated [`IdempotencyStoreSubstituteSubjectFactory`].
#[derive(Clone, PartialEq, Eq)]
pub struct SubstituteFromFactoryParams {
    /// Already-validated [`IdempotencyStoreSubstituteSubjectFactory`] supplying `declaration` and `wrapping_key`.
    pub factory: IdempotencyStoreSubstituteSubjectFactory,
    /// Initial explicit outer-edge refusal or healthy operational state.
    pub initial_state: IdempotencyStoreSubstituteState,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
    /// Optional least-authority holder namespace confining every port invocation on this handle.
    pub confined_namespace: Option<IdempotencyNamespace>,
}

/// Stateful in-memory [`crate::port::IIdempotencyStorePort`] substitute tracking explicit outer-edge states, virtual time, monotonic fencing tokens, `KMAC256`-encrypted single-use custody, and data-only settlement outcomes.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SETUP-VALID, BRANCH-SCOPE-NAMESPACE-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL
/// // Contract: IdempotencyStorePortSubstitute initializes via try_new, scopes onto a holder namespace, transitions states, advances its virtual clock, and reports a secret-free snapshot.
/// // Arrange: valid IdempotencyStorePortSubstituteConstructorParams and a holder namespace "holder.doc".
/// // Act: construct the substitute, derive a confined handle, transition to PreCustodyUnavailable, advance the clock by 250ms, and inspect its snapshot.
/// // Assert: snapshot reports active_state PreCustodyUnavailable, confined_namespace Some("holder.doc"), and advanced current_unix_millis.
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespaceOverrides, build_idempotency_namespace,
/// };
/// use idempotency_store_port::port_substitute::{
///     AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
///     IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
///     IdempotencyStoreSubstituteState, InspectSubstituteSnapshotParamsOverrides,
///     InspectSubstituteSnapshotPayloadOverrides, ScopeSubstituteNamespaceParamsOverrides,
///     ScopeSubstituteNamespacePayloadOverrides, TransitionSubstituteStateParamsOverrides,
///     TransitionSubstituteStatePayloadOverrides, build_advance_substitute_clock_params,
///     build_advance_substitute_clock_payload,
///     build_idempotency_store_port_substitute_constructor_params,
///     build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
///     build_scope_substitute_namespace_params, build_scope_substitute_namespace_payload,
///     build_transition_substitute_state_params, build_transition_substitute_state_payload,
/// };
///
/// // Arrange
/// let params = build_idempotency_store_port_substitute_constructor_params(
///     IdempotencyStorePortSubstituteConstructorParamsOverrides {
///         initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
/// let ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
///     namespace: Some("holder.doc".to_owned()),
/// });
///
/// // Act
/// let root = IdempotencyStorePortSubstitute::try_new(params)?;
/// let scoped = root.scope_to_namespace(
///     build_scope_substitute_namespace_params(ScopeSubstituteNamespaceParamsOverrides {
///         confined_namespace: Some(ns.clone()),
///     }),
///     build_scope_substitute_namespace_payload(ScopeSubstituteNamespacePayloadOverrides),
/// )?;
/// let _ = scoped.transition_service_state(
///     build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
///         target_state: Some(IdempotencyStoreSubstituteState::PreCustodyUnavailable),
///     }),
///     build_transition_substitute_state_payload(TransitionSubstituteStatePayloadOverrides),
/// );
/// let _ = scoped.advance_virtual_clock(
///     build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
///         delta_millis: Some(250),
///     }),
///     build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
/// )?;
/// let snap = scoped.inspect_snapshot(
///     build_inspect_substitute_snapshot_params(InspectSubstituteSnapshotParamsOverrides::default()),
///     build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
/// );
///
/// // Assert
/// assert_eq!(snap.active_state, IdempotencyStoreSubstituteState::PreCustodyUnavailable);
/// assert_eq!(snap.confined_namespace, Some(ns));
/// assert_eq!(snap.current_unix_millis, 1_700_000_000_250);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct IdempotencyStorePortSubstitute {
    pub(super) declaration: IdempotencyStoreDeclaration,
    pub(super) wrapping_key: SecretWrapper,
    pub(super) confined_namespace: Option<IdempotencyNamespace>,
    pub(super) shared_state: Arc<Mutex<SubstituteStoreState>>,
}

/// Control parameters for [`IdempotencyStorePortSubstitute::scope_to_namespace`] binding a derived handle to one confining holder namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeSubstituteNamespaceParams {
    /// Holder-scoped [`IdempotencyNamespace`] confining the derived handle.
    pub confined_namespace: IdempotencyNamespace,
}

/// Fieldless invocation payload for [`IdempotencyStorePortSubstitute::scope_to_namespace`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeSubstituteNamespacePayload;

/// Control parameters for [`IdempotencyStorePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionSubstituteStateParams {
    /// Target [`IdempotencyStoreSubstituteState`] active for subsequent calls.
    pub target_state: IdempotencyStoreSubstituteState,
}

/// Fieldless invocation payload for [`IdempotencyStorePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionSubstituteStatePayload;

/// State transition outcome returned by [`IdempotencyStorePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubstituteStateTransitioned {
    /// Previous active [`IdempotencyStoreSubstituteState`] before transition.
    pub previous_state: IdempotencyStoreSubstituteState,
    /// Newly active [`IdempotencyStoreSubstituteState`] after transition.
    pub active_state: IdempotencyStoreSubstituteState,
}

/// Control parameters for [`IdempotencyStorePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSubstituteClockParams {
    /// Virtual-clock advance delta in Unix milliseconds (`0..=u64::MAX`).
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`IdempotencyStorePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSubstituteClockPayload;

/// Virtual-clock advance confirmation returned by [`IdempotencyStorePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubstituteClockAdvanced {
    /// Virtual-clock Unix timestamp in milliseconds before advancing.
    pub previous_unix_millis: u64,
    /// Virtual-clock Unix timestamp in milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameters for [`IdempotencyStorePortSubstitute::inspect_snapshot`] projecting secret-free store metrics.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubstituteSnapshotParams {
    /// Optional holder [`IdempotencyNamespace`] filter intersected with `self.confined_namespace` when present.
    pub namespace_filter: Option<IdempotencyNamespace>,
}

/// Fieldless invocation payload for [`IdempotencyStorePortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubstituteSnapshotPayload;

/// Secret-free diagnostic snapshot returned by [`IdempotencyStorePortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreSubstituteSnapshot {
    /// Store member capability declaration bound to the substitute.
    pub declaration: IdempotencyStoreDeclaration,
    /// Optional holder namespace confining this handle.
    pub confined_namespace: Option<IdempotencyNamespace>,
    /// Current active [`IdempotencyStoreSubstituteState`].
    pub active_state: IdempotencyStoreSubstituteState,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Active encrypted at-rest custody slot count matching the snapshot namespace scope.
    pub active_encrypted_custody_slot_count: u32,
    /// Cumulative erased encrypted at-rest custody slot count across settlement, claim, and retention purge.
    pub erased_encrypted_custody_slot_count: u32,
    /// Count of persisted `StageLeasesAndOutcomes` records matching the snapshot namespace scope.
    pub stage_record_count: usize,
    /// Count of persisted `SagaRuns` records matching the snapshot namespace scope.
    pub saga_record_count: usize,
}
