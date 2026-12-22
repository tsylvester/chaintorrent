//! Outcome-encoding constants, closed boundary-admitted identifiers, admission return aliases, and identifier error surface for [`super`].

/// Nonzero additive version tag (`1_u8`) prepended ahead of every data-only `SettledOutputSlot` record written by [`super::reconcile_claim_stage`] so zero-initialized buffers never alias a valid outcome encoding (`XA-03`).
pub const CLAIM_RECONCILE_OUTCOME_ENCODING_VERSION_V1: u8 = 1_u8;

/// Fixed compile-time byte width (`73`) of the `CD-06` `HandoverAcceptance` claim-once summary record (`1`-byte version + `1`-byte output slot + `1`-byte issuance-secret form + `1`-byte handover policy + `1`-byte envelope algebra + `1`-byte custody mode tag + `64`-byte `ParameterSetDigest` + `1`-byte envelope form + `1`-byte statement form + `1`-byte proof form), strictly within `17..=8_388_608` without reading runtime payload lengths.
pub const CLAIM_HANDOVER_OUTCOME_RECORD_BYTES: usize = 73_usize;

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-spelling and invalid-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageReconcileDomain {
    /// Domain of [`ClaimStageReconcileDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`ClaimStageReconcileOutcomeKind`] (`"outcome_kind"`, wire code `2_u8`).
    OutcomeKind,
    /// Domain of [`ClaimStageReconcileFailureDisposition`] (`"failure_disposition"`, wire code `3_u8`).
    FailureDisposition,
}

/// Two-arm boundary admission return alias for [`ClaimStageReconcileDomain`].
pub type ClaimStageReconcileDomainAdmissionReturn =
    Result<ClaimStageReconcileDomain, ClaimStageReconcileIdentifierError>;

/// Closed identifier classifying settled reconciliation outcomes for structured instrumentation without `Debug` formatting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageReconcileOutcomeKind {
    /// Existing settled `OutputProducts` record replayed without querying or re-executing `IClaimStagePort` (`"already_settled"`, wire code `1_u8`).
    AlreadySettled,
    /// Outside-service settled `ClaimStageOutput` observed via `observe_settlement` and settled under `active_fencing_token` (`"observed_output"`, wire code `2_u8`).
    ObservedOutput,
    /// Outside-service data-only `ObservedSettlementOutcome` observed via `observe_settlement` and settled under `active_fencing_token` (`"observed_refusal"`, wire code `3_u8`).
    ObservedRefusal,
    /// Unrecorded effect re-executed via key-only `IClaimStagePort::invoke` (`ResumeByKey`) and settled under `active_fencing_token` (`"reexecuted_output"`, wire code `4_u8`).
    ReexecutedOutput,
}

/// Two-arm boundary admission return alias for [`ClaimStageReconcileOutcomeKind`].
pub type ClaimStageReconcileOutcomeKindAdmissionReturn =
    Result<ClaimStageReconcileOutcomeKind, ClaimStageReconcileIdentifierError>;

/// Closed reconciliation failure disposition guiding deterministic retry, deferral, replay, or operator escalation routing (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-ADMITTED, BRANCH-TRY-FROM-WIRE-CODE-ADMITTED
/// // Contract: ClaimStageReconcileFailureDisposition maps closed variants to canonical snake-case spellings and nonzero wire codes, round-trips boundary admission, and sets requires_operator_escalation() solely on OperatorEscalation.
/// // Arrange: ClaimStageReconcileFailureDisposition::TransientRetry and OperatorEscalation.
/// // Act: inspect name(), wire_code(), try_from_name(), try_from_wire_code(), and requires_operator_escalation().
/// // Assert: spellings and wire codes match their canonical literals, round-trip cleanly, and only OperatorEscalation requires operator escalation.
/// use claim_stage_port::reconcile::{
///     ClaimStageReconcileFailureDisposition, ClaimStageReconcileIdentifierError,
/// };
///
/// // Arrange
/// let retry = ClaimStageReconcileFailureDisposition::TransientRetry;
/// let escalate = ClaimStageReconcileFailureDisposition::OperatorEscalation;
///
/// // Act
/// let from_name = ClaimStageReconcileFailureDisposition::try_from_name(retry.name())?;
/// let from_code = ClaimStageReconcileFailureDisposition::try_from_wire_code(escalate.wire_code())?;
///
/// // Assert
/// assert_eq!(retry.name(), "transient_retry");
/// assert_eq!(escalate.wire_code(), 5_u8);
/// assert_eq!(from_name, ClaimStageReconcileFailureDisposition::TransientRetry);
/// assert_eq!(from_code, ClaimStageReconcileFailureDisposition::OperatorEscalation);
/// assert!(!retry.requires_operator_escalation());
/// assert!(escalate.requires_operator_escalation());
/// # Ok::<(), ClaimStageReconcileIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageReconcileFailureDisposition {
    /// Pre-dispatch intake, member registration, plan acceptance, or payload-scope refusal (`"pre_dispatch_refusal"`, wire code `1_u8`).
    PreDispatchRefusal,
    /// Active lease conflict, superseded fencing token, or already-settled race deferring to the winning holder (`"live_lease_deferral"`, wire code `2_u8`).
    LiveLeaseDeferral,
    /// Replay of an already-settled data-only outside-service refusal (`"settled_refusal_replay"`, wire code `3_u8`).
    SettledRefusalReplay,
    /// Pre-effect store or claim-stage failure safe to retry without mutating durable state (`"transient_retry"`, wire code `4_u8`).
    TransientRetry,
    /// Unresolvable durability, observation, consistency, or post-effect failure routed to `operator-escalation-port` (`"operator_escalation"`, wire code `5_u8`).
    OperatorEscalation,
}

/// Two-arm boundary admission return alias for [`ClaimStageReconcileFailureDisposition`].
pub type ClaimStageReconcileFailureDispositionAdmissionReturn =
    Result<ClaimStageReconcileFailureDisposition, ClaimStageReconcileIdentifierError>;

/// Uniquely owned, thread-safe, secret-free identifier boundary admission error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStageReconcileIdentifierError {
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnrecognizedName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: ClaimStageReconcileDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code (`0_u8` or out-of-range) matched no closed variant in `domain`.
    InvalidWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: ClaimStageReconcileDomain,
        /// Rejected boundary wire code.
        wire_code: u8,
    },
}
