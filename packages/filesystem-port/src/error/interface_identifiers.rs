//! Public single-use recovery capacity constant, closed wire-coded error identifiers, and narrowed holder-scope, mutating-operation, and failure-disposition closed subsets for [`super`].

use crate::declaration::MAX_DECLARED_SINGLE_USE_FORMS;

use super::interface::FilesystemErrorConstructionReason;

/// Maximum number of pre-custody [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] or [`protocol_products::deployment_identity::SingleUseDeploymentId`] items carried in [`super::FilesystemRecoveredInputs`] (`16`, aligned with [`MAX_DECLARED_SINGLE_USE_FORMS`]).
pub const MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS: usize = MAX_DECLARED_SINGLE_USE_FORMS;

/// Closed identifier naming every closed-set identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemErrorDomain {
    /// Error domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Failure disposition identifier set (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Family error cause-kind identifier set (`"cause_kind"`, wire code `3_u8`).
    CauseKind,
    /// Family-level refusal-kind identifier set (`"refusal_kind"`, wire code `4_u8`).
    RefusalKind,
}

/// Two-arm boundary admission return type for [`FilesystemErrorDomain`].
pub type FilesystemErrorDomainAdmissionReturn =
    Result<FilesystemErrorDomain, FilesystemErrorConstructionReason>;

/// Concrete-independent failure disposition classifying whether an irreversible filesystem mutation occurred or entered durable store custody (`SI-05@v2`, `PR-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY-ALLOWED, BRANCH-DISPOSITION-PRE-CUSTODY-RECOVERY-DISALLOWED
/// // Contract: FilesystemDisposition round-trips canonical snake-case names and nonzero wire codes and admits pre-custody recovery only on ValueRefusal and PreEffectFailure.
/// // Arrange: ValueRefusal and AmbiguousInFlightFailure variants.
/// // Act: inspect name, wire_code, try_from_name, try_from_wire_code, and admits_pre_custody_recovery across all four closed variants.
/// // Assert: spellings and wire codes round-trip, ValueRefusal and PreEffectFailure admit pre-custody recovery, and SettledPostEffectFailure and AmbiguousInFlightFailure disallow it.
/// use filesystem_port::error::{FilesystemDisposition, FilesystemErrorConstructionReason};
///
/// // Arrange
/// let refusal = FilesystemDisposition::ValueRefusal;
/// let ambiguous = FilesystemDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let refusal_by_name = FilesystemDisposition::try_from_name(refusal.name())?;
/// let ambiguous_by_code = FilesystemDisposition::try_from_wire_code(ambiguous.wire_code())?;
///
/// // Assert
/// assert_eq!(refusal.name(), "value_refusal");
/// assert_eq!(refusal.wire_code(), 1_u8);
/// assert_eq!(refusal_by_name, FilesystemDisposition::ValueRefusal);
/// assert!(FilesystemDisposition::ValueRefusal.admits_pre_custody_recovery());
/// assert!(FilesystemDisposition::PreEffectFailure.admits_pre_custody_recovery());
/// assert!(!FilesystemDisposition::SettledPostEffectFailure.admits_pre_custody_recovery());
/// assert_eq!(ambiguous.name(), "ambiguous_in_flight_failure");
/// assert_eq!(ambiguous.wire_code(), 4_u8);
/// assert_eq!(ambiguous_by_code, FilesystemDisposition::AmbiguousInFlightFailure);
/// assert!(!ambiguous.admits_pre_custody_recovery());
/// Ok::<(), FilesystemErrorConstructionReason>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemDisposition {
    /// Payload, slot-form, principal-permission (`SI-05`), content-addressing (`PR-04`), symlink/traversal, fingerprint, or replayed-refusal failure with zero irreversible mutation performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure occurring before an irreversible filesystem mutation enters in-flight durable idempotency store custody or touches its committed target (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Failure observed after an irreversible filesystem mutation has settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Deadline expiry, interrupted rename, or unconfirmed OS I/O failure occurring while an irreversible mutation is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`, `PR-04`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`FilesystemDisposition`].
pub type FilesystemDispositionAdmissionReturn =
    Result<FilesystemDisposition, FilesystemErrorConstructionReason>;

/// Closed discriminant classifying [`super::FilesystemErrorCause`] arms without naming concrete or vendor error types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemCauseKind {
    /// Uniquely owned opaque adapter or member error source (`"member_source"`, wire code `1_u8`).
    MemberSource,
    /// Family-level refusal detail where no live member error exists (`"refusal_detail"`, wire code `2_u8`).
    RefusalDetail,
}

/// Two-arm boundary admission return type for [`FilesystemCauseKind`].
pub type FilesystemCauseKindAdmissionReturn =
    Result<FilesystemCauseKind, FilesystemErrorConstructionReason>;

/// Closed discriminant classifying [`super::FilesystemRefusalDetail`] variants alongside disposition and input-recovery eligibility.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-RECEIPT-FORM, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-PRE-EFFECT-ONLY, BRANCH-REFUSAL-KIND-ADMITS-DISPOSITION-SETTLED-REPLAY-OR-CLAIM, BRANCH-REFUSAL-KIND-RECOVERED-INPUTS-ELIGIBILITY
/// // Contract: FilesystemRefusalKind enforces disposition compatibility and pre-custody recovered-input eligibility across all six refusal kinds.
/// // Arrange: ReceiptFormRefusal, LiveLeaseConflict, and ReplayedFailure variants.
/// // Act: evaluate admits_disposition and admits_recovered_inputs across ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// // Assert: ReceiptFormRefusal admits only ValueRefusal, LiveLeaseConflict admits pre-custody dispositions, ReplayedFailure refuses AmbiguousInFlightFailure and disallows recovered inputs.
/// use filesystem_port::error::{FilesystemDisposition, FilesystemRefusalKind};
///
/// // Arrange
/// let receipt = FilesystemRefusalKind::ReceiptFormRefusal;
/// let lease = FilesystemRefusalKind::LiveLeaseConflict;
/// let replay = FilesystemRefusalKind::ReplayedFailure;
///
/// // Act
/// let receipt_admits_val = receipt.admits_disposition(FilesystemDisposition::ValueRefusal);
/// let receipt_admits_pre = receipt.admits_disposition(FilesystemDisposition::PreEffectFailure);
/// let lease_admits_pre = lease.admits_disposition(FilesystemDisposition::PreEffectFailure);
/// let lease_admits_settled = lease.admits_disposition(FilesystemDisposition::SettledPostEffectFailure);
/// let replay_admits_settled = replay.admits_disposition(FilesystemDisposition::SettledPostEffectFailure);
/// let replay_admits_ambig = replay.admits_disposition(FilesystemDisposition::AmbiguousInFlightFailure);
///
/// // Assert
/// assert!(receipt_admits_val);
/// assert!(!receipt_admits_pre);
/// assert!(receipt.admits_recovered_inputs());
/// assert!(lease_admits_pre);
/// assert!(!lease_admits_settled);
/// assert!(lease.admits_recovered_inputs());
/// assert!(replay_admits_settled);
/// assert!(!replay_admits_ambig);
/// assert!(!replay.admits_recovered_inputs());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemRefusalKind {
    /// Slot receipt form refusal prior to decoding or mutation (`"receipt_form_refusal"`, wire code `1_u8`).
    ReceiptFormRefusal,
    /// Unconstructed or unselected [`crate::declaration::FilesystemIdentifier`] refusal (`"unselected_identifier"`, wire code `2_u8`).
    UnselectedIdentifier,
    /// Settled failure outcome replayed from durable idempotency store (`"replayed_failure"`, wire code `3_u8`).
    ReplayedFailure,
    /// Concurrent retry refusal while an in-flight lease grant remains active (`"live_lease_conflict"`, wire code `4_u8`).
    LiveLeaseConflict,
    /// Reuse refusal for an existing [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`] with a divergent fingerprint (`"key_payload_mismatch"`, wire code `5_u8`).
    KeyPayloadMismatch,
    /// Duplicate delivery refusal on a claim-once settled single-use output slot (`"already_claimed_single_use_output"`, wire code `6_u8`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return type for [`FilesystemRefusalKind`].
pub type FilesystemRefusalKindAdmissionReturn =
    Result<FilesystemRefusalKind, FilesystemErrorConstructionReason>;

/// Closed narrowed holder-scope subset confining [`protocol_products::deployment_identity::PrincipalId`] identity-partitioned stage error context (`SI-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-NARROWED-SUBSET-SPELLING-AND-WIDENING, BRANCH-CLOSED-SET-ORDER@v2
/// // Contract: FilesystemIdentityHolderScope orders strictly in ascending widened FilesystemHolderScope order and preserves canonical snake-case spellings across into_holder_scope.
/// // Arrange: FilesystemIdentityHolderScope::ALL slice.
/// // Act: inspect ALL ordering, name(), and into_holder_scope() across all three closed variants.
/// // Assert: ALL is strictly ascending, widened scopes ascend strictly, and every name() matches its widened FilesystemHolderScope::name().
/// use filesystem_port::declaration::FilesystemHolderScope;
/// use filesystem_port::error::FilesystemIdentityHolderScope;
///
/// // Arrange
/// let all = FilesystemIdentityHolderScope::ALL;
///
/// // Act
/// let widened = [
///     all[0].into_holder_scope(),
///     all[1].into_holder_scope(),
///     all[2].into_holder_scope(),
/// ];
///
/// // Assert
/// assert!(all[0] < all[1] && all[1] < all[2]);
/// assert_eq!(
///     widened,
///     [
///         FilesystemHolderScope::ConfigurationStore,
///         FilesystemHolderScope::JobAndIdempotencyStore,
///         FilesystemHolderScope::CustodyKeyringStore,
///     ]
/// );
/// assert!(widened[0] < widened[1] && widened[1] < widened[2]);
/// for scope in all {
///     assert_eq!(scope.name(), scope.into_holder_scope().name());
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemIdentityHolderScope {
    /// Widens to [`crate::declaration::FilesystemHolderScope::ConfigurationStore`] (`"configuration_store"`).
    Configuration,
    /// Widens to [`crate::declaration::FilesystemHolderScope::JobAndIdempotencyStore`] (`"job_and_idempotency_store"`).
    JobAndIdempotency,
    /// Widens to [`crate::declaration::FilesystemHolderScope::CustodyKeyringStore`] (`"custody_keyring_store"`).
    CustodyKeyring,
}

/// Closed narrowed holder-scope subset enumerating non-identity-partitioned and non-content-addressed filesystem scopes (`SI-05@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemUnindexedHolderScope {
    /// Widens to [`crate::declaration::FilesystemHolderScope::IpcEndpointDirectory`] (`"ipc_endpoint_directory"`).
    IpcEndpointDirectory,
    /// Widens to [`crate::declaration::FilesystemHolderScope::LogsAndMetricsStore`] (`"logs_and_metrics_store"`).
    LogsAndMetricsStore,
    /// Widens to [`crate::declaration::FilesystemHolderScope::TemporaryDirectory`] (`"temporary_directory"`).
    TemporaryDirectory,
    /// Widens to [`crate::declaration::FilesystemHolderScope::ServiceLifecycleStore`] (`"service_lifecycle_store"`).
    ServiceLifecycleStore,
    /// Widens to [`crate::declaration::FilesystemHolderScope::PackageManagerConfigScope`] (`"package_manager_config_scope"`).
    PackageManagerConfigScope,
}

/// Closed narrowed operation subset enumerating the five irreversible mutating [`crate::declaration::FilesystemOperationKind`] variants (`PR-04@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemMutatingOperationKind {
    /// Widens to [`crate::declaration::FilesystemOperationKind::EnsureScopedDirectory`] (`"ensure_scoped_directory"`).
    EnsureScopedDirectory,
    /// Widens to [`crate::declaration::FilesystemOperationKind::AtomicTempThenRenameWrite`] (`"atomic_temp_then_rename_write"`).
    AtomicTempThenRenameWrite,
    /// Widens to [`crate::declaration::FilesystemOperationKind::FinalizeProvisionalWrite`] (`"finalize_provisional_write"`).
    FinalizeProvisionalWrite,
    /// Widens to [`crate::declaration::FilesystemOperationKind::CompensateProvisionalWrite`] (`"compensate_provisional_write"`).
    CompensateProvisionalWrite,
    /// Widens to [`crate::declaration::FilesystemOperationKind::RemoveScopedEntry`] (`"remove_scoped_entry"`).
    RemoveScopedEntry,
}

/// Closed narrowed failure-disposition subset admitting pre-custody single-use input recovery (`SI-05@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemPreCustodyDisposition {
    /// Widens to [`FilesystemDisposition::ValueRefusal`] (`"value_refusal"`).
    ValueRefusal,
    /// Widens to [`FilesystemDisposition::PreEffectFailure`] (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Closed narrowed failure-disposition subset classifying post-custody settled or in-flight unsettled failures (`PR-04@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemPostCustodyDisposition {
    /// Widens to [`FilesystemDisposition::SettledPostEffectFailure`] (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Widens to [`FilesystemDisposition::AmbiguousInFlightFailure`] (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Closed narrowed failure-disposition subset excluding [`FilesystemDisposition::AmbiguousInFlightFailure`] for settled replay and claim-once refusals (`PR-04@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemNonAmbiguousDisposition {
    /// Widens to [`FilesystemDisposition::ValueRefusal`] (`"value_refusal"`).
    ValueRefusal,
    /// Widens to [`FilesystemDisposition::PreEffectFailure`] (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Widens to [`FilesystemDisposition::SettledPostEffectFailure`] (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
}
