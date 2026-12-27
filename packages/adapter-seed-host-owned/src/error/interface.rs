//! Public closed-set diagnostic identifiers, constructor parameter structs, move-only ticket attachment refusal types, and uniquely owned thread-safe [`OwnedSeedHostError`] surface for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;
use filesystem_port::declaration::FilesystemOperationKind;
use filesystem_port::error::FilesystemError;
use hashing_port::declaration::HashingOperationKind;
use hashing_port::error::HashingError;
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreError;
use seed_host_port::declaration::{SeedHostOperationKind, SeedHostSingleUseTicket};
use seed_host_port::error::SeedHostDisposition;
use storage_port::declaration::StorageTableId;
use storage_port::error::StorageError;
use transport_port::declaration::TransportOperationKind;
use transport_port::error::TransportError;

use crate::declaration::OwnedSeedHostDeclarationError;

/// Closed diagnostic failure-kind identifier classifying every [`OwnedSeedHostError`] variant (`SW-03@v2`, `XA-04@v4`).
///
/// Omits [`std::fmt::Display`] so boundary rendering routes exclusively through [`Self::name`].
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OwnedSeedHostFailureKind maps every closed variant to its canonical snake-case spelling and orders ALL strictly ascending.
/// // Arrange: OwnedSeedHostFailureKind::ALL.
/// // Act: inspect canonical spellings and pairwise Ord ordering across ALL.
/// // Assert: ALL has 11 variants, starts with "declaration_invariant", ends with "call_deadline_expired", and is strictly ascending.
/// use adapter_seed_host_owned::error::OwnedSeedHostFailureKind;
///
/// // Arrange
/// let all = OwnedSeedHostFailureKind::ALL;
///
/// // Act
/// let first_name = all[0].name();
/// let last_name = all[10].name();
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(all.len(), 11);
/// assert_eq!(first_name, "declaration_invariant");
/// assert_eq!(last_name, "call_deadline_expired");
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedSeedHostFailureKind {
    /// Post-admission declaration invariant refusal carrying [`OwnedSeedHostDeclarationError`].
    DeclarationInvariant,
    /// Inner `clock-port` dependency failure carrying [`ClockError`].
    ClockDependency,
    /// Inner `filesystem-port` dependency failure carrying [`FilesystemError`].
    FilesystemDependency,
    /// Inner `idempotency-store-port` dependency failure carrying [`IdempotencyStoreError`].
    IdempotencyStoreDependency,
    /// Inner `storage-port` dependency failure carrying [`StorageError`].
    StorageDependency,
    /// Inner `transport-port` dependency failure carrying [`TransportError`].
    TransportDependency,
    /// Inner `hashing-port` dependency failure carrying [`HashingError`].
    HashingDependency,
    /// Local ciphertext or Bao/CT-Merkle outboard verification failure.
    LocalOutboardIntegrity,
    /// Holding-policy, retention, quota, or custody-transition conflict.
    HoldingPolicyConflict,
    /// Active schedule window, battery-power, or metered-network pause refusal.
    ScheduleOrPowerPaused,
    /// Configured operational call deadline ceiling expired.
    CallDeadlineExpired,
}

/// Closed local `3.125%` (`CT-MERKLE-512-4K-V1`) and `6.25%` (`BLAKE3`/`Bao`) outboard and ciphertext integrity failure classifier (`SW-03@v2`, `XA-04@v4`).
///
/// Omits [`std::fmt::Display`] so boundary rendering routes exclusively through [`Self::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedOutboardFailureReason {
    /// Expected local outboard sidecar artifact was absent from local ciphertext custody.
    MissingOutboardArtifact,
    /// Local outboard byte length disagreed with the authenticated object geometry.
    OutboardLengthMismatch,
    /// Recomputed Merkle root disagreed with the authenticated `bytes64` target root.
    RootDigestMismatch,
    /// Local ciphertext payload was truncated short of its authenticated byte extent.
    TruncatedCiphertextPayload,
}

/// Closed local holding-policy, quota, and custody-transition conflict classifier (`SW-03@v2`, `XA-04@v4`).
///
/// Omits [`std::fmt::Display`] so boundary rendering routes exclusively through [`Self::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedHoldingPolicyConflictReason {
    /// Eviction or downgrade targeted a non-evictable `Obligated` holding.
    ObligatedNonEvictable,
    /// Local ciphertext store byte-capacity quota ceiling was exhausted.
    QuotaExhausted,
    /// Requested custody lifecycle transition was invalid from the current local state.
    InvalidCustodyTransition,
    /// Target `bytes64`-root holding record was missing from the local ciphertext index.
    MissingHoldingRecord,
}

/// Closed schedule-window, battery-power, and metered-network pause classifier (`SW-03@v2`, `XA-04@v4`).
///
/// Omits [`std::fmt::Display`] so boundary rendering routes exclusively through [`Self::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedPauseReason {
    /// Current wall-clock time fell outside the configured active seeding schedule window.
    OutsideScheduleWindow,
    /// Host power state was on battery while battery-pause policy was active.
    OnBatteryPower,
    /// Active network link was metered while metered-network pause policy was active.
    MeteredNetworkActive,
}

/// Closed actionable, secret-free recovery-guidance identifier paired with every [`OwnedSeedHostError`] (`XA-04@v4`).
///
/// Omits [`std::fmt::Display`] so boundary rendering routes exclusively through [`Self::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OwnedSeedHostRecoveryAction {
    /// Inspect holder declaration bounds, authority scope, or non-hashing dependency value refusal.
    CheckDeclarationOrAuthorityScope,
    /// Retry the pre-effect operation with bounded backoff.
    RetryWithBoundedBackoff,
    /// Execute key-only `seed-host-port/reconcile` custody reconciliation before retrying.
    ReconcileInFlightCustody,
    /// Inspect local outboard integrity and refetch authenticated pieces without bypassing Merkle verification.
    InspectLocalOutboardAndRefetch,
    /// Inspect local ciphertext store byte quota, obligated retention, and holding lifecycle state.
    InspectCiphertextQuotaAndRetention,
    /// Wait for the configured schedule window, external power, or unmetered network state.
    WaitForScheduleOrPowerWindow,
    /// Inspect settled local ciphertext index and idempotency outcome state rather than repeating a settled mutation.
    InspectSettledCustodyState,
}

/// Closed call-deadline phase pairing pre-effect single-use ticket custody against ambiguous in-flight deadlines (`SW-03@v2`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum OwnedDeadlinePhase {
    /// Deadline expired before entering durable in-flight custody (`PreEffectFailure`), admitting optional ticket recovery.
    PreEffect {
        /// Optional unconsumed move-only public single-use stage ticket preserved by move.
        unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
    },
    /// Deadline expired while custody mutation was in flight (`AmbiguousInFlightFailure`), forbidding ticket attachment by type.
    AmbiguousInFlight,
}

/// Secret-free reason explaining why [`OwnedSeedHostError::try_with_unconsumed_ticket`] refused attaching a ticket (`SW-03@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnedSeedHostTicketAttachReason {
    /// Failure disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) forbids single-use ticket recovery.
    DispositionForbidsSingleUseRecovery {
        /// Concrete-independent failure disposition that forbade ticket attachment.
        disposition: SeedHostDisposition,
    },
    /// Error already carries an attached unconsumed single-use ticket.
    TicketAlreadyAttached,
}

/// Decomposed owned fields extracted by consuming [`OwnedSeedHostTicketAttachError::into_parts`].
pub struct OwnedSeedHostTicketAttachErrorParts {
    /// Typed refusal reason explaining why ticket attachment was rejected.
    pub reason: OwnedSeedHostTicketAttachReason,
    /// Original [`OwnedSeedHostError`] returned intact by move.
    pub error: OwnedSeedHostError,
    /// Incoming move-only [`SeedHostSingleUseTicket`] returned intact by move.
    pub unconsumed_ticket: SeedHostSingleUseTicket,
}

pub(super) struct OwnedSeedHostTicketAttachErrorRepr {
    pub(super) reason: OwnedSeedHostTicketAttachReason,
    pub(super) error: OwnedSeedHostError,
    pub(super) unconsumed_ticket: SeedHostSingleUseTicket,
}

/// Move-only ticket-attachment refusal returning both the original [`OwnedSeedHostError`] and incoming [`SeedHostSingleUseTicket`] intact by move (`SW-03@v2`).
pub struct OwnedSeedHostTicketAttachError {
    pub(super) repr: Box<OwnedSeedHostTicketAttachErrorRepr>,
}

/// Named two-arm return alias for [`OwnedSeedHostError::try_with_unconsumed_ticket`].
pub type OwnedSeedHostAttachTicketReturn =
    Result<OwnedSeedHostError, OwnedSeedHostTicketAttachError>;

/// Constructor parameters for [`OwnedSeedHostError::from_declaration_error`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct OwnedDeclarationInvariantErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Unchanged [`OwnedSeedHostDeclarationError`] cause.
    pub source: OwnedSeedHostDeclarationError,
    /// Optional unconsumed move-only public single-use stage ticket.
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Constructor parameters for [`OwnedSeedHostError::from_clock_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedClockDependencyErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Inner `clock-port` operation that failed.
    pub clock_operation: ClockOperationKind,
    /// Unchanged uniquely owned [`ClockError`] cause.
    pub source: ClockError,
}

/// Constructor parameters for [`OwnedSeedHostError::from_filesystem_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedFilesystemDependencyErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Inner `filesystem-port` operation that failed.
    pub filesystem_operation: FilesystemOperationKind,
    /// Unchanged uniquely owned [`FilesystemError`] cause.
    pub source: FilesystemError,
}

/// Constructor parameters for [`OwnedSeedHostError::from_idempotency_store_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedIdempotencyStoreDependencyErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Inner `idempotency-store-port` operation that failed.
    pub store_operation: IdempotencyStoreOperationKind,
    /// Unchanged uniquely owned [`IdempotencyStoreError`] cause.
    pub source: IdempotencyStoreError,
}

/// Constructor parameters for [`OwnedSeedHostError::from_storage_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedStorageDependencyErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Inner `storage-port` table associated with the failure.
    pub storage_table: StorageTableId,
    /// Unchanged uniquely owned [`StorageError`] cause.
    pub source: StorageError,
}

/// Constructor parameters for [`OwnedSeedHostError::from_transport_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedTransportDependencyErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Inner `transport-port` operation that failed.
    pub transport_operation: TransportOperationKind,
    /// Unchanged uniquely owned [`TransportError`] cause.
    pub source: TransportError,
}

/// Constructor parameters for [`OwnedSeedHostError::from_hashing_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct OwnedHashingDependencyErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Inner `hashing-port` operation that failed.
    pub hashing_operation: HashingOperationKind,
    /// Unchanged uniquely owned [`HashingError`] cause.
    pub source: HashingError,
}

/// Constructor parameters for [`OwnedSeedHostError::from_local_outboard_integrity`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct OwnedLocalOutboardIntegrityErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Closed local outboard integrity failure classifier.
    pub reason: OwnedOutboardFailureReason,
    /// Optional unconsumed move-only public single-use stage ticket.
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Constructor parameters for [`OwnedSeedHostError::from_holding_policy_conflict`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct OwnedHoldingPolicyConflictErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Closed holding-policy conflict classifier.
    pub reason: OwnedHoldingPolicyConflictReason,
    /// Optional unconsumed move-only public single-use stage ticket.
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Constructor parameters for [`OwnedSeedHostError::from_schedule_or_power_paused`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct OwnedScheduleOrPowerPausedErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Closed schedule/power/network pause classifier.
    pub reason: OwnedPauseReason,
    /// Optional unconsumed move-only public single-use stage ticket.
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Constructor parameters for [`OwnedSeedHostError::from_call_deadline_expired`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct OwnedCallDeadlineExpiredErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Configured operational call deadline ceiling in milliseconds (zero measured elapsed duration).
    pub deadline_millis: u64,
    /// Pre-effect or ambiguous in-flight deadline phase.
    pub phase: OwnedDeadlinePhase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnedDeadlinePhaseKind {
    PreEffect,
    AmbiguousInFlight,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum OwnedSeedHostErrorDetail {
    DeclarationInvariant {
        source: OwnedSeedHostDeclarationError,
    },
    ClockDependency {
        clock_operation: ClockOperationKind,
        source: ClockError,
    },
    FilesystemDependency {
        filesystem_operation: FilesystemOperationKind,
        source: FilesystemError,
    },
    IdempotencyStoreDependency {
        store_operation: IdempotencyStoreOperationKind,
        source: IdempotencyStoreError,
    },
    StorageDependency {
        storage_table: StorageTableId,
        source: StorageError,
    },
    TransportDependency {
        transport_operation: TransportOperationKind,
        source: TransportError,
    },
    HashingDependency {
        hashing_operation: HashingOperationKind,
        source: HashingError,
    },
    LocalOutboardIntegrity {
        reason: OwnedOutboardFailureReason,
    },
    HoldingPolicyConflict {
        reason: OwnedHoldingPolicyConflictReason,
    },
    ScheduleOrPowerPaused {
        reason: OwnedPauseReason,
    },
    CallDeadlineExpired {
        deadline_millis: u64,
        phase_kind: OwnedDeadlinePhaseKind,
    },
}

pub(super) struct OwnedSeedHostErrorRepr {
    pub(super) operation: Option<SeedHostOperationKind>,
    pub(super) detail: OwnedSeedHostErrorDetail,
    pub(super) unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Consuming decomposition of [`OwnedSeedHostError`] separating any unconsumed [`SeedHostSingleUseTicket`] by move (`SW-03@v2`).
pub struct OwnedSeedHostErrorSplit {
    /// Original [`OwnedSeedHostError`] with `unconsumed_single_use_ticket` cleared to `None`.
    pub error_without_ticket: OwnedSeedHostError,
    /// Extracted optional unconsumed move-only [`SeedHostSingleUseTicket`].
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Pointer-sized, uniquely owned, thread-safe member error for `adapter-seed-host-owned` (`SW-03@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, XA-04@v4, BRANCH-ERROR-FROM-LOCAL-LEAF, BRANCH-DISPOSITION-VALUE-REFUSAL, BRANCH-RECOVERY-LOCAL-LEAF-AND-HASHING, BRANCH-INTO-SEED-HOST-ERROR-PRE-EFFECT
/// // Contract: OwnedSeedHostError::from_local_outboard_integrity is pointer-sized, classifies ValueRefusal with InspectLocalOutboardAndRefetch, and lifts any unconsumed SeedHostSingleUseTicket into SeedHostError while preserving &OwnedSeedHostError via downcast_member_source.
/// // Arrange: a DeploymentAllocation SeedHostSingleUseTicket and OwnedLocalOutboardIntegrityErrorParams for RootDigestMismatch on PinCustody.
/// // Act: construct OwnedSeedHostError, inspect metadata, convert via into_seed_host_error, downcast &OwnedSeedHostError, and recover the ticket.
/// // Assert: size_of::<OwnedSeedHostError>() == size_of::<usize>(), disposition is ValueRefusal, recovery_action is InspectLocalOutboardAndRefetch, downcast succeeds, and the recovered ticket matches DeploymentId.
/// use std::mem::size_of;
///
/// use adapter_seed_host_owned::error::{
///     OwnedLocalOutboardIntegrityErrorParams, OwnedOutboardFailureReason, OwnedSeedHostError,
///     OwnedSeedHostFailureKind, OwnedSeedHostRecoveryAction,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView,
///     SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
/// };
/// use seed_host_port::declaration::{
///     SeedHostIdentifier, SeedHostOperationKind, SeedHostSingleUseTicket,
///     SeedHostSingleUseTicketConstructorParams, SeedHostSingleUseTicketPayload,
/// };
/// use seed_host_port::error::SeedHostDisposition;
///
/// // Arrange
/// let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let ticket = SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
///     payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation),
/// })
/// .map_err(|err| err.reason().clone())?;
/// let expected_form = ticket.single_use_form_descriptor();
///
/// // Act
/// let error = OwnedSeedHostError::from_local_outboard_integrity(
///     OwnedLocalOutboardIntegrityErrorParams {
///         operation: Some(SeedHostOperationKind::PinCustody),
///         reason: OwnedOutboardFailureReason::RootDigestMismatch,
///         unconsumed_single_use_ticket: Some(ticket),
///     },
/// );
/// let kind = error.kind();
/// let disposition = error.disposition();
/// let recovery = error.recovery_action();
/// let seed_host_error = error.into_seed_host_error();
/// let downcast_reason = seed_host_error
///     .downcast_member_source::<OwnedSeedHostError>()
///     .and_then(OwnedSeedHostError::outboard_failure_reason);
/// let recovered = seed_host_error.into_unconsumed_single_use_ticket();
///
/// // Assert
/// assert_eq!(size_of::<OwnedSeedHostError>(), size_of::<usize>());
/// assert_eq!(kind, OwnedSeedHostFailureKind::LocalOutboardIntegrity);
/// assert_eq!(disposition, SeedHostDisposition::ValueRefusal);
/// assert_eq!(recovery, OwnedSeedHostRecoveryAction::InspectLocalOutboardAndRefetch);
/// assert_eq!(downcast_reason, Some(OwnedOutboardFailureReason::RootDigestMismatch));
/// assert_eq!(
///     recovered.as_ref().map(SeedHostSingleUseTicket::single_use_form_descriptor),
///     Some(expected_form)
/// );
/// assert_eq!(SeedHostIdentifier::Owned.name(), "owned");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct OwnedSeedHostError {
    pub(super) repr: Box<OwnedSeedHostErrorRepr>,
}
