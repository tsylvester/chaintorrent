//! Stateful in-memory [`CredentialStorePortSubstitute`], constructor parameters, control/clock/snapshot structs, and internal mutex-guarded keystore slot storage for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use idempotency_store_port::call::IdempotencyStoreCallParams;
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope, CredentialStoreIdentifier,
    WrappingKeySlotId, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};

use super::interface_contract::CredentialStoreSubstituteSubjectFactory;
use super::interface_identifiers_and_errors::CredentialStoreSubstituteState;

pub(super) struct SealedKeystoreMaterial {
    pub(super) ciphertext_and_tag: Vec<u8>,
}

impl Drop for SealedKeystoreMaterial {
    fn drop(&mut self) {
        self.ciphertext_and_tag.fill(0_u8);
        self.ciphertext_and_tag.clear();
    }
}

pub(super) struct SubstituteKeystoreSlotRecord {
    pub(super) wrapping_key_width: WrappingKeyWidthClass,
    pub(super) lifecycle_state: WrappingKeySlotLifecycleState,
    pub(super) recorded_fencing_token: Option<FencingToken>,
    pub(super) owner_stage_key: Option<ExecutionStageIdempotencyKey>,
    pub(super) sealed_material: Option<SealedKeystoreMaterial>,
}

pub(super) type PrincipalSlotMap = BTreeMap<WrappingKeySlotId, SubstituteKeystoreSlotRecord>;

pub(super) struct SubstituteKeystoreState {
    pub(super) active_state: CredentialStoreSubstituteState,
    pub(super) current_unix_millis: u64,
    pub(super) active_sealed_key_count: u32,
    pub(super) erased_sealed_key_count: u32,
    pub(super) slots: BTreeMap<PrincipalId, PrincipalSlotMap>,
}

/// Fallible constructor parameters for [`CredentialStorePortSubstitute::try_new`] (`IW-04`, `CR-07`, `XA-03`).
#[derive(Clone)]
pub struct CredentialStorePortSubstituteConstructorParams {
    /// Member capability, width, operation, finality, and holder-scope declaration.
    pub declaration: CredentialStoreDeclaration,
    /// Initial explicit outer-edge operational or fault-injection state.
    pub initial_state: CredentialStoreSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating and sealing stored wrapping keys.
    pub keystore_master_seal_key: SecretWrapper,
    /// Backing stateful in-memory `idempotency-store-port` substitute coordinating durable stage leases and outcomes.
    pub idempotency_store_substitute: IdempotencyStorePortSubstitute,
    /// Backing `idempotency-store-port` call parameters binding namespace, timing policy, and stage operations.
    pub idempotency_store_params: IdempotencyStoreCallParams,
    /// Additive settlement outcome-record version supported by `declaration`.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Optional least-authority holder scope confining this handle to a subset of `declaration.holder_scope()`.
    pub confined_holder_scope: Option<CredentialStoreHolderScope>,
}

/// Infallible constructor parameters for [`CredentialStorePortSubstitute::from_subject_factory`].
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialStoreSubstituteFromFactoryParams {
    /// Already-validated [`CredentialStoreSubstituteSubjectFactory`] supplying declaration, seal key, and backing store factory.
    pub factory: CredentialStoreSubstituteSubjectFactory,
    /// Initial explicit outer-edge operational or fault-injection state.
    pub initial_state: CredentialStoreSubstituteState,
    /// Validated nonzero initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: NonZeroU64,
}

/// Stateful in-memory [`crate::port::ICredentialStorePort`] substitute sealing wrapping keys in memory and coordinating stage leases over [`IdempotencyStorePortSubstitute`] (`IW-04`, `CR-07`, `XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-SETUP-VALID, BRANCH-SCOPE-HOLDER-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL
/// // Contract: CredentialStorePortSubstitute initializes via try_new, derives a holder-scoped handle, transitions service state, advances both virtual clocks atomically, and reports a secret-free snapshot.
/// // Arrange: valid CredentialStorePortSubstituteConstructorParams with a default holder scope.
/// // Act: construct the substitute, derive a scoped handle, transition to KeychainLocked, advance virtual clock by 500ms, and inspect its snapshot.
/// // Assert: snapshot reports KeychainLocked, advanced timestamp, and zero active/erased sealed keys without exposing secrets.
/// use credential_store_port::port_substitute::{
///     AdvanceCredentialStoreSubstituteClockParams, AdvanceCredentialStoreSubstituteClockPayload,
///     CredentialStorePortSubstitute, CredentialStorePortSubstituteConstructorParamsOverrides,
///     CredentialStoreSubstituteState, InspectCredentialStoreSubstituteSnapshotParams,
///     InspectCredentialStoreSubstituteSnapshotPayload, ScopeCredentialStoreSubstituteParams,
///     ScopeCredentialStoreSubstitutePayload, TransitionCredentialStoreSubstituteStateParams,
///     TransitionCredentialStoreSubstituteStatePayload,
///     build_credential_store_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let params = build_credential_store_port_substitute_constructor_params(
///     CredentialStorePortSubstituteConstructorParamsOverrides {
///         initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
/// let holder_scope = params.declaration.holder_scope().clone();
///
/// // Act
/// let root = CredentialStorePortSubstitute::try_new(params)?;
/// let scoped = root.scope_to_holder(
///     ScopeCredentialStoreSubstituteParams {
///         confined_holder_scope: holder_scope,
///     },
///     ScopeCredentialStoreSubstitutePayload {},
/// )?;
/// let transitioned = scoped.transition_service_state(
///     TransitionCredentialStoreSubstituteStateParams {
///         target_state: CredentialStoreSubstituteState::KeychainLocked,
///     },
///     TransitionCredentialStoreSubstituteStatePayload {},
/// );
/// let advanced = scoped.advance_virtual_clock(
///     AdvanceCredentialStoreSubstituteClockParams { delta_millis: 500 },
///     AdvanceCredentialStoreSubstituteClockPayload {},
/// )?;
/// let snap = scoped.inspect_snapshot(
///     InspectCredentialStoreSubstituteSnapshotParams {
///         principal_filter: None,
///     },
///     InspectCredentialStoreSubstituteSnapshotPayload {},
/// );
///
/// // Assert
/// assert_eq!(transitioned.previous_state, CredentialStoreSubstituteState::Healthy);
/// assert_eq!(transitioned.active_state, CredentialStoreSubstituteState::KeychainLocked);
/// assert_eq!(advanced.current_unix_millis, 1_700_000_000_500);
/// assert_eq!(snap.active_state, CredentialStoreSubstituteState::KeychainLocked);
/// assert_eq!(snap.current_unix_millis, 1_700_000_000_500);
/// assert_eq!(snap.active_sealed_key_count, 0);
/// assert_eq!(snap.erased_sealed_key_count, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct CredentialStorePortSubstitute {
    pub(super) declaration: CredentialStoreDeclaration,
    pub(super) keystore_master_seal_key: SecretWrapper,
    pub(super) idempotency_store_substitute: IdempotencyStorePortSubstitute,
    pub(super) idempotency_store_params: IdempotencyStoreCallParams,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) confined_holder_scope: Option<CredentialStoreHolderScope>,
    pub(super) shared_state: Arc<Mutex<SubstituteKeystoreState>>,
}

/// Control parameters for [`CredentialStorePortSubstitute::scope_to_holder`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeCredentialStoreSubstituteParams {
    /// Narrowed holder scope whose namespace matches and principals are a subset of the active holder scope.
    pub confined_holder_scope: CredentialStoreHolderScope,
}

/// Fieldless invocation payload for [`CredentialStorePortSubstitute::scope_to_holder`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeCredentialStoreSubstitutePayload {}

/// Control parameters for [`CredentialStorePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionCredentialStoreSubstituteStateParams {
    /// Target [`CredentialStoreSubstituteState`] active for subsequent calls.
    pub target_state: CredentialStoreSubstituteState,
}

/// Fieldless invocation payload for [`CredentialStorePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionCredentialStoreSubstituteStatePayload {}

/// State transition outcome returned by [`CredentialStorePortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSubstituteStateTransitioned {
    /// Previous active [`CredentialStoreSubstituteState`] before transition.
    pub previous_state: CredentialStoreSubstituteState,
    /// Newly active [`CredentialStoreSubstituteState`] after transition.
    pub active_state: CredentialStoreSubstituteState,
}

/// Control parameters for [`CredentialStorePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCredentialStoreSubstituteClockParams {
    /// Virtual-clock advance delta in Unix milliseconds (`0..=u64::MAX`).
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`CredentialStorePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCredentialStoreSubstituteClockPayload {}

/// Virtual-clock advance confirmation returned by [`CredentialStorePortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSubstituteClockAdvanced {
    /// Virtual-clock Unix timestamp in milliseconds before advancing.
    pub previous_unix_millis: u64,
    /// Virtual-clock Unix timestamp in milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameters for [`CredentialStorePortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectCredentialStoreSubstituteSnapshotParams {
    /// Optional holder [`PrincipalId`] filter intersected with `effective_declaration().holder_scope().authorized_principals()`.
    pub principal_filter: Option<PrincipalId>,
}

/// Fieldless invocation payload for [`CredentialStorePortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectCredentialStoreSubstituteSnapshotPayload {}

/// Secret-free diagnostic snapshot returned by [`CredentialStorePortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreSubstituteSnapshot {
    /// Operating-system keystore member identifier bound to the substitute.
    pub identifier: CredentialStoreIdentifier,
    /// Active keystore namespace text from `effective_declaration().holder_scope()`.
    pub keystore_namespace: String,
    /// Current active [`CredentialStoreSubstituteState`].
    pub active_state: CredentialStoreSubstituteState,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Count of `Provisional` slot records in the matching principal scope.
    pub provisional_slot_count: u32,
    /// Count of `Active` slot records in the matching principal scope.
    pub active_slot_count: u32,
    /// Count of `CompensatedRemoved` slot records in the matching principal scope.
    pub compensated_removed_slot_count: u32,
    /// Count of `Retired` slot records in the matching principal scope.
    pub retired_slot_count: u32,
    /// Count of active in-memory sealed wrapping-key buffers in the matching principal scope.
    pub active_sealed_key_count: u32,
    /// Cumulative count of scrubbed in-memory sealed wrapping-key buffers.
    pub erased_sealed_key_count: u32,
}
