//! Data-only settlement framing constants and closed wire-coded reconcile identifier enums for [`super`].

use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use super::interface_error::FilesystemReconcileContextError;

/// Canonical single [`boundary_wrappers::idempotency_primitives::SettledOutputSlot`] index recorded in [`idempotency_store_port::declaration::IdempotencyOutcomeRecord`] for committed mutating filesystem operations (`0_u16`).
pub const FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX: u16 = 0_u16;

/// Nonzero leading additive frame-version byte on data-only filesystem output-slot and observed-settlement fact buffers (`1_u8`, reserving `0_u8` so zero-filled buffers never alias a valid version).
pub const FILESYSTEM_OUTCOME_FACT_FRAME_VERSION: u8 = 1_u8;

/// Byte width (`24_usize`) of the non-Merkle data-only filesystem committed outcome summary buffer (`>= MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES` and `<= MAX_OUTCOME_PAYLOAD_BYTE_LENGTH`).
pub const FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES: usize = 24_usize;

/// Byte width (`88_usize`, `24` header bytes plus `MERKLE_ROOT_BYTE_LENGTH`) of the Merkle-verified data-only filesystem committed outcome summary buffer.
pub const FILESYSTEM_MERKLE_OUTCOME_SUMMARY_BYTES: usize =
    FILESYSTEM_PUBLIC_OUTCOME_SUMMARY_BYTES + MERKLE_ROOT_BYTE_LENGTH;

/// Byte width (`16_usize`) of the data-only `ObservedSettlementFactKind::NoEffectObserved` fact buffer (`<= MAX_OBSERVED_FACT_BYTE_LENGTH`).
pub const FILESYSTEM_NO_EFFECT_OBSERVED_FACT_BYTES: usize = 16_usize;

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalReconcileIdentifierAdmissionReturn<T> =
    Result<T, FilesystemReconcileContextError>;

/// Closed identifier naming every closed-set identifier domain in [`super`] for typed boundary refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-RECONCILE-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: FilesystemReconcileDomain::ALL ascends strictly in Ord and wire_code order and every variant round-trips canonical name and wire code.
/// // Arrange: FilesystemReconcileDomain::ALL slice.
/// // Act: collect variants into a BTreeSet and round-trip each variant through try_from_name and try_from_wire_code.
/// // Assert: BTreeSet order reproduces ALL verbatim, wire codes span 1..=5 strictly ascending, and both admissions recover each variant.
/// use std::collections::BTreeSet;
/// use filesystem_port::reconcile::{FilesystemReconcileContextError, FilesystemReconcileDomain};
///
/// // Arrange
/// let all = FilesystemReconcileDomain::ALL;
///
/// // Act
/// let ordered: Vec<FilesystemReconcileDomain> =
///     all.iter().rev().copied().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), all.as_slice());
/// for (idx, domain) in all.iter().copied().enumerate() {
///     let expected_code = u8::try_from(idx + 1).expect("5 variants fit in u8");
///     assert_eq!(domain.wire_code(), expected_code);
///     assert_eq!(FilesystemReconcileDomain::try_from_name(domain.name())?, domain);
///     assert_eq!(FilesystemReconcileDomain::try_from_wire_code(domain.wire_code())?, domain);
/// }
/// Ok::<(), FilesystemReconcileContextError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemReconcileDomain {
    /// Reconcile domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// No-effect settlement policy identifier set (`"no_effect_policy"`, wire code `2_u8`).
    NoEffectPolicy,
    /// Reconcile outcome flavor identifier set (`"outcome_flavor"`, wire code `3_u8`).
    OutcomeFlavor,
    /// Reconcile failure disposition identifier set (`"failure_disposition"`, wire code `4_u8`).
    FailureDisposition,
    /// Target probe observation state identifier set (`"target_observation"`, wire code `5_u8`).
    TargetObservation,
}

/// Two-arm boundary admission return alias for [`FilesystemReconcileDomain`].
pub type FilesystemReconcileDomainReconcileAdmissionReturn =
    Result<FilesystemReconcileDomain, FilesystemReconcileContextError>;

/// Closed policy governing whether a post-reclamation `ValueRefusal` confirming zero committed mutation retains in-flight custody or settles a data-only `NoEffectObserved` fact releasing single-use inputs once by move.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemNoEffectSettlementPolicy {
    /// Leaves durable store custody in flight for caller retry or completer escalation (`"retain_in_flight_for_retry_or_escalation"`, wire code `1_u8`).
    RetainInFlightForRetryOrEscalation,
    /// Records data-only `NoEffectObserved` settlement releasing custodied single-use inputs once by move; refused on `SagaFinalizer` and `SagaCompensation` legs (`"settle_observed_no_effect_on_value_refusal"`, wire code `2_u8`).
    SettleObservedNoEffectOnValueRefusal,
}

/// Two-arm boundary admission return alias for [`FilesystemNoEffectSettlementPolicy`].
pub type FilesystemNoEffectSettlementPolicyReconcileAdmissionReturn =
    Result<FilesystemNoEffectSettlementPolicy, FilesystemReconcileContextError>;

/// Closed discriminant classifying the three settled outcomes of [`super::ReconcileFilesystemStageSuccessReturn`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemReconcileOutcomeKind {
    /// `ResumeStageByKey` found the stage already settled as `OutputProducts` (`"already_settled_replay"`, wire code `1_u8`).
    AlreadySettledReplay,
    /// Reclaimed stage converged on disk and settled data-only `OutputProducts` (`"reconciled_committed"`, wire code `2_u8`).
    ReconciledCommitted,
    /// Confirmed zero committed mutation and settled data-only `NoEffectObserved` releasing single-use inputs once (`"settled_no_effect"`, wire code `3_u8`).
    SettledNoEffect,
}

/// Two-arm boundary admission return alias for [`FilesystemReconcileOutcomeKind`].
pub type FilesystemReconcileOutcomeKindReconcileAdmissionReturn =
    Result<FilesystemReconcileOutcomeKind, FilesystemReconcileContextError>;

/// Closed failure disposition classifying [`super::FilesystemReconcileError`] for retry vs operator escalation routing.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-RECONCILE-DISPOSITION-ESCALATION-FLAG
/// // Contract: FilesystemReconcileDisposition::requires_operator_escalation returns true solely for UnresolvableEscalationRequired and false for all other variants.
/// // Arrange: all four closed FilesystemReconcileDisposition variants.
/// // Act: evaluate requires_operator_escalation on each variant.
/// // Assert: PreReclamationRefusal, ActiveLeaseConflict, and RetryableTransient return false while UnresolvableEscalationRequired returns true.
/// use filesystem_port::reconcile::FilesystemReconcileDisposition;
///
/// // Arrange
/// let all = FilesystemReconcileDisposition::ALL;
///
/// // Act
/// let flags: Vec<bool> = all
///     .iter()
///     .copied()
///     .map(FilesystemReconcileDisposition::requires_operator_escalation)
///     .collect();
///
/// // Assert
/// assert_eq!(flags, vec![false, false, false, true]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemReconcileDisposition {
    /// Pre-reclamation validation, declaration, receipt, acceptance, or non-conflict store refusal (`"pre_reclamation_refusal"`, wire code `1_u8`).
    PreReclamationRefusal,
    /// Active unexpired lease held by another caller (`"active_lease_conflict"`, wire code `2_u8`).
    ActiveLeaseConflict,
    /// Transient pre-effect or retryable in-flight store/filesystem failure (`"retryable_transient"`, wire code `3_u8`).
    RetryableTransient,
    /// Unresolvable post-custody or structural failure requiring operator escalation (`"unresolvable_escalation_required"`, wire code `4_u8`).
    UnresolvableEscalationRequired,
}

/// Two-arm boundary admission return alias for [`FilesystemReconcileDisposition`].
pub type FilesystemReconcileDispositionReconcileAdmissionReturn =
    Result<FilesystemReconcileDisposition, FilesystemReconcileContextError>;

/// Closed pre-resume committed-target probe observation state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemTargetProbeState {
    /// No pre-resume `ReadCommittedEntry` probe ran (`"not_probed"`, wire code `1_u8`).
    NotProbed,
    /// Pre-resume probe observed the committed target absent (`"observed_absent"`, wire code `2_u8`).
    ObservedAbsent,
    /// Pre-resume probe observed the committed target present (`"observed_present"`, wire code `3_u8`).
    ObservedPresent,
}

/// Two-arm boundary admission return alias for [`FilesystemTargetProbeState`].
pub type FilesystemTargetProbeStateReconcileAdmissionReturn =
    Result<FilesystemTargetProbeState, FilesystemReconcileContextError>;
