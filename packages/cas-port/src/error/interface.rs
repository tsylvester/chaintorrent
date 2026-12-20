//! Public closed-set identifiers, disposition narrowings, mutating-operation target selector, admission error, and re-exported refusal/error boundary types for [`super`].

use crate::declaration::CasPrimaryIrreversibleOperationKind;

pub use super::interface_error::{
    CasError, CasErrorCauseInput, CasErrorCauseRef, CasErrorConstructorError,
    CasErrorConstructorParams, CasErrorInvariantViolation, CasErrorRecoverySplit,
    CasErrorTryNewReturn, CasLiveLeaseRefusalErrorParams, CasMemberErrorSource,
    CasPostCustodyMemberErrorParams, CasPostCustodyRefusalErrorParams,
    CasPreEffectMemberErrorParams, CasPreEffectRefusalErrorParams,
    CasReadOnlyResumeRefusalErrorParams, CasTicketlessIrreversibleErrorParams,
    CasUnselectedMemberErrorParams, CasValidErrorParams,
};
pub use super::interface_refusal::{
    CasPostCustodyEligibleRefusalDetail, CasRefusalDetail, CasRefusalDetailNarrowing,
    CasTicketEligibleRefusalDetail, CasTicketlessIrreversibleRefusalDetail,
};

/// Internal admission return alias shared across boundary-admitted closed-set helpers in [`super`].
pub(super) type InternalErrorAdmissionReturn<T> = Result<T, CasErrorAdmissionError>;

/// Closed identifier naming every boundary-admitted unit closed-set domain in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasErrorDomain {
    /// The [`CasErrorDomain`] closed set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// The [`CasDisposition`] closed set (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// The [`CasPreEffectDisposition`] closed set (`"pre_effect_disposition"`, wire code `3_u8`).
    PreEffectDisposition,
    /// The [`CasPostCustodyDisposition`] closed set (`"post_custody_disposition"`, wire code `4_u8`).
    PostCustodyDisposition,
    /// The [`CasRecoveryAction`] closed set (`"recovery_action"`, wire code `5_u8`).
    RecoveryAction,
}

/// Two-arm boundary admission outcome for [`CasErrorDomain`].
pub type CasErrorDomainAdmissionReturn = Result<CasErrorDomain, CasErrorAdmissionError>;

/// Concrete-independent plaintext CAS failure disposition partitioning pre-custody and post-custody outcomes (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-ADMITS-SINGLE-USE-PRE-EFFECT, BRANCH-DISPOSITION-NARROW-PRE-EFFECT, BRANCH-NARROWED-DISPOSITION-WIDEN
/// // Contract: CasDisposition maps canonical names and wire codes, admits single-use recovery on pre-effect variants, and round-trips into_narrowing/into_disposition.
/// // Arrange: CasDisposition::PreEffectFailure.
/// // Act: read name/wire_code, admit back via try_from_name/try_from_wire_code, check admits_single_use_recovery, narrow, and widen.
/// // Assert: name equals "pre_effect_failure", wire_code equals 2_u8, admissions round-trip, admits_single_use_recovery is true, and narrowing widens back identically.
/// use cas_port::error::{
///     CasDisposition, CasDispositionNarrowing, CasErrorAdmissionError, CasPreEffectDisposition,
/// };
///
/// // Arrange
/// let disposition = CasDisposition::PreEffectFailure;
///
/// // Act
/// let name = disposition.name();
/// let code = disposition.wire_code();
/// let from_name = CasDisposition::try_from_name(name)?;
/// let from_code = CasDisposition::try_from_wire_code(code)?;
/// let admits = disposition.admits_single_use_recovery();
/// let narrowed = disposition.into_narrowing();
///
/// // Assert
/// assert_eq!(name, "pre_effect_failure");
/// assert_eq!(code, 2_u8);
/// assert_eq!(from_name, CasDisposition::PreEffectFailure);
/// assert_eq!(from_code, CasDisposition::PreEffectFailure);
/// assert!(admits);
/// assert_eq!(
///     narrowed,
///     CasDispositionNarrowing::PreEffect(CasPreEffectDisposition::PreEffectFailure)
/// );
/// assert_eq!(
///     CasPreEffectDisposition::PreEffectFailure.into_disposition(),
///     CasDisposition::PreEffectFailure
/// );
/// # Ok::<(), CasErrorAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasDisposition {
    /// Payload, policy, or service refusal performed with zero irreversible side effect (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure occurring before an irreversible effect enters durable store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled under durable custody (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure occurring while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission outcome for [`CasDisposition`].
pub type CasDispositionAdmissionReturn = Result<CasDisposition, CasErrorAdmissionError>;

/// Narrowed pre-custody subset of [`CasDisposition`] eligible to return an unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] by move (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPreEffectDisposition {
    /// Payload, policy, or service refusal with zero irreversible effect (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure before an irreversible effect enters durable store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
}

/// Two-arm boundary admission outcome for [`CasPreEffectDisposition`].
pub type CasPreEffectDispositionAdmissionReturn =
    Result<CasPreEffectDisposition, CasErrorAdmissionError>;

/// Narrowed post-custody subset of [`CasDisposition`] carrying zero unconsumed single-use inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPostCustodyDisposition {
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`, wire code `1_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `2_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission outcome for [`CasPostCustodyDisposition`].
pub type CasPostCustodyDispositionAdmissionReturn =
    Result<CasPostCustodyDisposition, CasErrorAdmissionError>;

/// Closed consuming narrowing sum partitioning [`CasDisposition`] into pre-custody vs post-custody failure classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasDispositionNarrowing {
    /// Pre-custody failure class eligible to carry an unconsumed single-use input.
    PreEffect(CasPreEffectDisposition),
    /// Post-custody failure class whose single-use inputs are already committed in durable store custody.
    PostCustody(CasPostCustodyDisposition),
}

/// Typed safe recovery-action identifier surfaced across control surfaces without parsing diagnostics or suggesting insecure bypasses (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasRecoveryAction {
    /// Verify stage plan parameters, member declarations, and slot-form wiring (`"verify_plan_and_member_wiring"`, wire code `1_u8`).
    VerifyPlanAndMemberWiring,
    /// Discard unverified or policy-violating staged bytes and refetch a verified symlink-free source (`"discard_staged_bytes_and_refetch_verified_source"`, wire code `2_u8`).
    DiscardStagedBytesAndRefetchVerifiedSource,
    /// Advance the caller's resolution workflow to the next content source without calling remote or auth paths from CAS (`"advance_to_next_resolution_source"`, wire code `3_u8`).
    AdvanceToNextResolutionSource,
    /// Adjust plaintext CAS quota, unpin inactive projects, or review non-re-authorizable eviction posture without deleting ciphertext (`"adjust_plaintext_quota_or_unpin_inactive_projects"`, wire code `4_u8`).
    AdjustPlaintextQuotaOrUnpinInactiveProjects,
    /// Await active lease completion or reconcile a lapsed idempotency key (`"await_active_lease_or_reconcile_lapsed_key"`, wire code `5_u8`).
    AwaitActiveLeaseOrReconcileLapsedKey,
    /// Issue a fresh stage idempotency key for distinct payload work instead of reusing or re-claiming (`"issue_fresh_idempotency_key_for_distinct_payload"`, wire code `6_u8`).
    IssueFreshIdempotencyKeyForDistinctPayload,
    /// Inspect the settled data-only outcome and compensate or escalate the saga (`"inspect_settled_outcome_and_compensate_or_escalate"`, wire code `7_u8`).
    InspectSettledOutcomeAndCompensateOrEscalate,
    /// Inspect member adapter diagnostics and retry the pre-effect operation safely (`"inspect_member_adapter_diagnostics_and_retry_pre_effect"`, wire code `8_u8`).
    InspectMemberAdapterDiagnosticsAndRetryPreEffect,
}

/// Two-arm boundary admission outcome for [`CasRecoveryAction`].
pub type CasRecoveryActionAdmissionReturn = Result<CasRecoveryAction, CasErrorAdmissionError>;

/// Parameterized closed selector restricting post-custody and saga-custody error constructors to the six mutating CAS operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasIrreversibleOperationTarget {
    /// Primary mutating CAS operation (`CommitArtifact`, `PinProject`, or `UnpinProject`).
    Primary(CasPrimaryIrreversibleOperationKind),
    /// Saga finalizer committing a staged CAS entry (`FinalizeCommit`).
    FinalizeCommit,
    /// Saga compensation rolling back a staged or committed CAS entry (`CompensateCommit`).
    CompensateCommit,
    /// Unpinned plaintext CAS quota eviction (`EnforceQuotaEviction`).
    EnforceQuotaEviction,
}

/// Secret-free boundary admission error returned when boundary text or wire codes fail closed-set validation in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasErrorAdmissionError {
    /// Boundary text matched no canonical spelling in `domain` (raw input text is never stored).
    UnknownBoundarySpelling {
        /// Closed domain that rejected the boundary spelling.
        domain: CasErrorDomain,
    },
    /// Boundary `u8` wire code was `0_u8` or exceeded the declared maximum wire code for `domain`.
    UnknownWireCode {
        /// Closed domain that rejected `wire_code`.
        domain: CasErrorDomain,
        /// Rejected boundary wire code.
        wire_code: u8,
    },
}
