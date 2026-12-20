//! Public capability constant, closed error-domain, disposition, narrowing, receipt-slot, cause-kind, refusal-kind, recovery-action, and text-admission error types for [`super`].

pub use super::interface_error::{
    LifecycleError, LifecycleErrorCause, LifecycleErrorCauseRef, LifecycleErrorConstructionError,
    LifecycleErrorConstructorParams, LifecycleErrorInvariantViolation, LifecycleErrorParts,
    LifecycleErrorSpec, LifecycleErrorTryNewReturn, LifecycleErrorVerifiedParams,
    LifecycleRefusalDetail, LifecycleVerifiedPreCustodyRefusalDetail,
};

/// Canonical capability identifier emitted by [`LifecycleError::capability_name`], `Display`, and structured instrumentation outcome events (`"lifecycle"`).
pub const LIFECYCLE_CAPABILITY_NAME: &str = "lifecycle";

/// Closed identifier naming every text-admitted identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleErrorDomain {
    /// [`LifecycleErrorDomain`] itself (`"domain"`).
    Domain,
    /// [`LifecycleDisposition`] (`"disposition"`).
    Disposition,
    /// [`LifecyclePreCustodyDisposition`] (`"pre_custody_disposition"`).
    PreCustodyDisposition,
    /// [`LifecyclePostCustodyDisposition`] (`"post_custody_disposition"`).
    PostCustodyDisposition,
    /// [`LifecycleReceiptSlot`] (`"receipt_slot"`).
    ReceiptSlot,
    /// [`LifecycleCauseKind`] (`"cause_kind"`).
    CauseKind,
    /// [`LifecycleRefusalKind`] (`"refusal_kind"`).
    RefusalKind,
    /// [`LifecycleRecoveryAction`] (`"recovery_action"`).
    RecoveryAction,
}

/// Two-arm boundary text-admission return type for [`LifecycleErrorDomain`].
pub type LifecycleErrorDomainAdmissionReturn =
    Result<LifecycleErrorDomain, LifecycleErrorIdentifierError>;

/// Closed concrete-independent lifecycle failure disposition shared across all OS lifecycle adapters and family entrypoints.
///
/// # Examples
///
/// ```
/// // Covers: SI-06, IC-03, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DISPOSITION-NARROW-PRE-CUSTODY, BRANCH-DISPOSITION-NARROW-AFTER-CUSTODY-HANDOFF
/// // Contract: LifecycleDisposition maps each variant to its canonical spelling, admits known names, and partitions pre-custody vs post-custody subsets.
/// // Arrange: PreEffectFailure and AmbiguousInFlightFailure dispositions.
/// // Act: project name(), admit via try_from_name, check admits_single_use_recovery(), and narrow via into_narrowing().
/// // Assert: spellings round-trip, pre-custody admits recovery and narrows to PreCustody, and post-custody forbids recovery and narrows to AfterCustodyHandoff.
/// use lifecycle_port::error::{
///     LifecycleDisposition, LifecycleDispositionNarrowing, LifecycleErrorIdentifierError,
///     LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
/// };
///
/// // Arrange
/// let pre = LifecycleDisposition::PreEffectFailure;
/// let post = LifecycleDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let pre_parsed = LifecycleDisposition::try_from_name(pre.name())?;
/// let post_parsed = LifecycleDisposition::try_from_name(post.name())?;
/// let pre_narrowed = pre.into_narrowing();
/// let post_narrowed = post.into_narrowing();
///
/// // Assert
/// assert_eq!(pre_parsed, LifecycleDisposition::PreEffectFailure);
/// assert_eq!(post_parsed, LifecycleDisposition::AmbiguousInFlightFailure);
/// assert!(pre.admits_single_use_recovery());
/// assert!(!post.admits_single_use_recovery());
/// assert_eq!(
///     pre_narrowed,
///     LifecycleDispositionNarrowing::PreCustody(LifecyclePreCustodyDisposition::PreEffectFailure)
/// );
/// assert_eq!(
///     post_narrowed,
///     LifecycleDispositionNarrowing::AfterCustodyHandoff(
///         LifecyclePostCustodyDisposition::AmbiguousInFlight
///     )
/// );
/// # Ok::<(), LifecycleErrorIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleDisposition {
    /// Payload or service refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary text-admission return type for [`LifecycleDisposition`].
pub type LifecycleDispositionAdmissionReturn =
    Result<LifecycleDisposition, LifecycleErrorIdentifierError>;

/// Narrowed closed subset of [`LifecycleDisposition`] admitting pre-custody single-use authorization recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePreCustodyDisposition {
    /// Payload or service refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible effect enters in-flight durable store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Two-arm boundary text-admission return type for [`LifecyclePreCustodyDisposition`].
pub type LifecyclePreCustodyDispositionAdmissionReturn =
    Result<LifecyclePreCustodyDisposition, LifecycleErrorIdentifierError>;

/// Narrowed closed subset of [`LifecycleDisposition`] after durable custody handoff where single-use recovery is forbidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePostCustodyDisposition {
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Two-arm boundary text-admission return type for [`LifecyclePostCustodyDisposition`].
pub type LifecyclePostCustodyDispositionAdmissionReturn =
    Result<LifecyclePostCustodyDisposition, LifecycleErrorIdentifierError>;

/// Closed consuming narrowing sum partitioning [`LifecycleDisposition`] into pre-custody and post-custody subsets without runtime re-checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleDispositionNarrowing {
    /// Pre-custody failure disposition admitting single-use authorization recovery.
    PreCustody(LifecyclePreCustodyDisposition),
    /// Post-custody failure disposition forbidding single-use authorization attachment.
    AfterCustodyHandoff(LifecyclePostCustodyDisposition),
}

/// Closed receipt-verification slot identifier typing both input-slot and outcome-slot receipt refusals without raw strings.
///
/// # Examples
///
/// ```
/// // Covers: SI-06, IC-03, BRANCH-RECEIPT-SLOT-INPUT-CONVERSION, BRANCH-RECEIPT-SLOT-OUTCOME-NONE
/// // Contract: LifecycleReceiptSlot converts input slots bijectively and returns None for Outcome::input_slot().
/// // Arrange: LifecycleInputSlot::Command and LifecycleReceiptSlot::Outcome.
/// // Act: widen Command via from_input_slot and project input_slot() on both Command and Outcome.
/// // Assert: Command round-trips bijectively while Outcome projects to None.
/// use lifecycle_port::declaration::LifecycleInputSlot;
/// use lifecycle_port::error::LifecycleReceiptSlot;
///
/// // Arrange
/// let input_slot = LifecycleInputSlot::Command;
///
/// // Act
/// let receipt_slot = LifecycleReceiptSlot::from_input_slot(input_slot);
/// let projected_command = receipt_slot.input_slot();
/// let projected_outcome = LifecycleReceiptSlot::Outcome.input_slot();
///
/// // Assert
/// assert_eq!(receipt_slot, LifecycleReceiptSlot::Command);
/// assert_eq!(projected_command, Some(LifecycleInputSlot::Command));
/// assert_eq!(projected_outcome, None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleReceiptSlot {
    /// Primary lifecycle command input slot (`"command"`).
    Command,
    /// Optional single-use lifecycle authorization input slot (`"authorization"`).
    Authorization,
    /// Emitted or replayed lifecycle outcome product slot (`"outcome"`).
    Outcome,
}

/// Two-arm boundary text-admission return type for [`LifecycleReceiptSlot`].
pub type LifecycleReceiptSlotAdmissionReturn =
    Result<LifecycleReceiptSlot, LifecycleErrorIdentifierError>;

/// Closed cause-classification identifier distinguishing opaque member error sources from family-level refusal details.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleCauseKind {
    /// Uniquely owned opaque concrete or adapter member error source (`"member_source"`).
    MemberSource,
    /// Closed family-level refusal detail where no live member error exists (`"refusal_detail"`).
    RefusalDetail,
}

/// Two-arm boundary text-admission return type for [`LifecycleCauseKind`].
pub type LifecycleCauseKindAdmissionReturn =
    Result<LifecycleCauseKind, LifecycleErrorIdentifierError>;

/// Closed identifier naming every family-level refusal classification in [`LifecycleRefusalDetail`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleRefusalKind {
    /// Product receipt verification refused an input or outcome slot (`"receipt_form_refusal"`).
    ReceiptFormRefusal,
    /// Caller supplied a lifecycle member identifier not registered for this plan (`"unselected_identifier"`).
    UnselectedIdentifier,
    /// Durable idempotency store replayed a settled failure observation (`"replayed_failure"`).
    ReplayedFailure,
    /// Another active lease currently holds the stage idempotency key (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// Reused idempotency key carried a payload fingerprint differing from the recorded stage (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary text-admission return type for [`LifecycleRefusalKind`].
pub type LifecycleRefusalKindAdmissionReturn =
    Result<LifecycleRefusalKind, LifecycleErrorIdentifierError>;

/// Closed safe recovery-action identifier mapped deterministically from every `(disposition, cause)` pair without insecure bypasses (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleRecoveryAction {
    /// Supply an accepted lifecycle command or authorization form conforming to the stage plan (`"supply_accepted_lifecycle_form"`).
    SupplyAcceptedLifecycleForm,
    /// Select a lifecycle member identifier registered for the target host plan (`"select_registered_lifecycle_member"`).
    SelectRegisteredLifecycleMember,
    /// Await active lease completion or run lapsed-lease reconciliation (`"await_or_reconcile_live_lease"`).
    AwaitOrReconcileLiveLease,
    /// Issue a fresh idempotency key for distinct parameters or re-execution (`"issue_fresh_idempotency_key"`).
    IssueFreshIdempotencyKey,
    /// Inspect the observed outside-service settlement record before deciding next steps (`"inspect_observed_service_settlement"`).
    InspectObservedServiceSettlement,
    /// Retry the pre-effect lifecycle call before custody handoff (`"retry_pre_effect_lifecycle_call"`).
    RetryPreEffectLifecycleCall,
}

/// Two-arm boundary text-admission return type for [`LifecycleRecoveryAction`].
pub type LifecycleRecoveryActionAdmissionReturn =
    Result<LifecycleRecoveryAction, LifecycleErrorIdentifierError>;

/// Secret-free uniquely owned boundary text-admission error returned by identifier `try_from_name` parsers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleErrorIdentifierError {
    /// Boundary text did not match any closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose closed spelling table was consulted.
        domain: LifecycleErrorDomain,
        /// Unrecognized boundary spelling that failed admission.
        unrecognized_name: String,
    },
}
