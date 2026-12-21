//! Public bounds constant, closed-set unit identifiers, disposition narrowings, boundary admission error, and re-exports for [`super`].

pub use super::interface_error::{
    RedirectError, RedirectErrorCause, RedirectErrorConstructorParams, RedirectErrorParts,
    RedirectErrorSingleUseSplit, RedirectErrorTryNewReturn, RedirectErrorValidationError,
    RedirectLiveRefusalDetail, RedirectOpaqueMemberError, RedirectPostCustodyMemberErrorParams,
    RedirectPostCustodyRefusalDetailParams, RedirectPreEffectMemberErrorParams,
    RedirectPreEffectRefusalDetailParams, RedirectRefusalDetail, RedirectRefusalDetailNarrowing,
    RedirectReplayedFailureParams, RedirectSingleUseCommitErrorParams,
};

/// Maximum number of `std::error::Error::source` hops inspected by [`RedirectError::find_source_in_chain`] (`32`).
pub const MAX_ERROR_SOURCE_CHAIN_DEPTH: usize = 32_usize;

/// Closed identifier naming every unit identifier domain in [`super`] for typed admission refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectErrorDomain {
    /// The [`RedirectErrorDomain`] domain itself (`"domain"`, tag `1`).
    Domain,
    /// The [`RedirectDisposition`] domain (`"disposition"`, tag `2`).
    Disposition,
    /// The [`RedirectPreEffectDisposition`] domain (`"pre_effect_disposition"`, tag `3`).
    PreEffectDisposition,
    /// The [`RedirectPostCustodyDisposition`] domain (`"post_custody_disposition"`, tag `4`).
    PostCustodyDisposition,
    /// The [`RedirectReplayDisposition`] domain (`"replay_disposition"`, tag `5`).
    ReplayDisposition,
    /// The [`RedirectErrorCauseKind`] domain (`"error_cause_kind"`, tag `6`).
    ErrorCauseKind,
    /// The [`RedirectRefusalKind`] domain (`"refusal_kind"`, tag `7`).
    RefusalKind,
    /// The [`RedirectReceiptSlot`] domain (`"receipt_slot"`, tag `8`).
    ReceiptSlot,
}

/// Two-arm boundary admission outcome for [`RedirectErrorDomain`].
pub type RedirectErrorDomainReturn = Result<RedirectErrorDomain, RedirectErrorAdmissionError>;

/// Concrete-independent package-manager redirect failure disposition classifying every failure without concrete or OS-vendor variants (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG, BRANCH-DISPOSITION-PRE-EFFECT-PARTITION, BRANCH-DISPOSITION-POST-CUSTODY-PARTITION, BRANCH-DISPOSITION-REPLAY-ADMITTED, BRANCH-DISPOSITION-REPLAY-DISALLOWED
/// // Contract: RedirectDisposition round-trips canonical names and nonzero tags, refuses unknown names and zero/out-of-range tags, and partitions custody and replay subsets.
/// // Arrange: ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure alongside invalid name "npm_drift" and reserved tag 0_u8.
/// // Act: inspect name(), tag(), from_name(), from_tag(), custody predicates/narrowing, and replay predicates/narrowing.
/// // Assert: valid spellings and tags admit their variants, invalid inputs return typed RedirectErrorAdmissionError, pre-effect variants admit single-use recovery, and settled variants admit replay.
/// use redirect_port::error::{
///     RedirectDisposition, RedirectDispositionCustodyNarrowing,
///     RedirectDispositionReplayNarrowing, RedirectErrorAdmissionError, RedirectErrorDomain,
///     RedirectPostCustodyDisposition, RedirectPreEffectDisposition, RedirectReplayDisposition,
/// };
///
/// // Arrange
/// let value_refusal = RedirectDisposition::ValueRefusal;
/// let pre_effect = RedirectDisposition::PreEffectFailure;
/// let settled = RedirectDisposition::SettledPostEffectFailure;
/// let ambiguous = RedirectDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let by_name = RedirectDisposition::from_name(pre_effect.name())?;
/// let by_tag = RedirectDisposition::from_tag(settled.tag())?;
/// let bad_name = RedirectDisposition::from_name("npm_drift");
/// let bad_tag = RedirectDisposition::from_tag(0_u8);
/// let pre_custody = pre_effect.into_custody_narrowing();
/// let post_custody = ambiguous.into_custody_narrowing();
/// let replay_ok = value_refusal.into_replay_narrowing();
/// let replay_no = pre_effect.into_replay_narrowing();
///
/// // Assert
/// assert_eq!(by_name, RedirectDisposition::PreEffectFailure);
/// assert_eq!(by_tag, RedirectDisposition::SettledPostEffectFailure);
/// assert_eq!(
///     bad_name,
///     Err(RedirectErrorAdmissionError::UnrecognizedIdentifierName {
///         domain: RedirectErrorDomain::Disposition,
///         unrecognized_name: "npm_drift".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_tag,
///     Err(RedirectErrorAdmissionError::OutOfRangeIdentifierTag {
///         domain: RedirectErrorDomain::Disposition,
///         tag: 0_u8,
///     })
/// );
/// assert!(value_refusal.admits_unconsumed_single_use());
/// assert!(!settled.admits_unconsumed_single_use());
/// assert!(settled.admits_replayed_failure());
/// assert!(!ambiguous.admits_replayed_failure());
/// assert_eq!(
///     pre_custody,
///     RedirectDispositionCustodyNarrowing::PreEffect(
///         RedirectPreEffectDisposition::PreEffectFailure
///     )
/// );
/// assert_eq!(
///     post_custody,
///     RedirectDispositionCustodyNarrowing::PostCustody(
///         RedirectPostCustodyDisposition::AmbiguousInFlightFailure
///     )
/// );
/// assert_eq!(
///     replay_ok,
///     RedirectDispositionReplayNarrowing::Replay(RedirectReplayDisposition::ValueRefusal)
/// );
/// assert_eq!(
///     replay_no,
///     RedirectDispositionReplayNarrowing::NonReplay(RedirectDisposition::PreEffectFailure)
/// );
/// # Ok::<(), RedirectErrorAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectDisposition {
    /// Payload or service refusal with zero irreversible host effect performed (`"value_refusal"`, tag `1`).
    ValueRefusal,
    /// Failure before an irreversible host effect entered in-flight durable store custody (`"pre_effect_failure"`, tag `2`).
    PreEffectFailure,
    /// Observed failure after an irreversible host effect settled (`"settled_post_effect_failure"`, tag `3`).
    SettledPostEffectFailure,
    /// Failure while an irreversible host effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, tag `4`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission outcome for [`RedirectDisposition`].
pub type RedirectDispositionReturn = Result<RedirectDisposition, RedirectErrorAdmissionError>;

/// Narrowed pre-effect disposition subset admitting optional unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectPreEffectDisposition {
    /// Payload or service refusal with zero irreversible effect (`"value_refusal"`, tag `1`).
    ValueRefusal,
    /// Failure prior to in-flight durable store custody (`"pre_effect_failure"`, tag `2`).
    PreEffectFailure,
}

/// Two-arm boundary admission outcome for [`RedirectPreEffectDisposition`].
pub type RedirectPreEffectDispositionReturn =
    Result<RedirectPreEffectDisposition, RedirectErrorAdmissionError>;

/// Narrowed post-custody disposition subset making unconsumed single-use attachment unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectPostCustodyDisposition {
    /// Settled post-effect failure (`"settled_post_effect_failure"`, tag `1`).
    SettledPostEffectFailure,
    /// Ambiguous in-flight unsettled failure (`"ambiguous_in_flight_failure"`, tag `2`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission outcome for [`RedirectPostCustodyDisposition`].
pub type RedirectPostCustodyDispositionReturn =
    Result<RedirectPostCustodyDisposition, RedirectErrorAdmissionError>;

/// Narrowed settled disposition subset admitted for data-only `ReplayedFailure` constructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectReplayDisposition {
    /// Settled no-effect refusal replay (`"value_refusal"`, tag `1`).
    ValueRefusal,
    /// Settled post-effect failure replay (`"settled_post_effect_failure"`, tag `2`).
    SettledPostEffectFailure,
}

/// Two-arm boundary admission outcome for [`RedirectReplayDisposition`].
pub type RedirectReplayDispositionReturn =
    Result<RedirectReplayDisposition, RedirectErrorAdmissionError>;

/// Closed consuming narrowing sum partitioning [`RedirectDisposition`] into pre-effect vs post-custody subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectDispositionCustodyNarrowing {
    /// Pre-effect disposition admitting optional unconsumed single-use input recovery.
    PreEffect(RedirectPreEffectDisposition),
    /// Post-custody disposition forbidding unconsumed single-use input attachment.
    PostCustody(RedirectPostCustodyDisposition),
}

/// Closed consuming narrowing sum partitioning [`RedirectDisposition`] into replay-admitted vs non-replay dispositions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectDispositionReplayNarrowing {
    /// Settled disposition admitted for `ReplayedFailure`.
    Replay(RedirectReplayDisposition),
    /// Non-replayable pre-custody or unsettled in-flight disposition preserved unchanged.
    NonReplay(RedirectDisposition),
}

/// Closed identifier distinguishing opaque member sources from closed family-level refusal details.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectErrorCauseKind {
    /// Uniquely owned opaque concrete or adapter member error (`"member_source"`, tag `1`).
    MemberSource,
    /// Closed family-level refusal detail (`"refusal_detail"`, tag `2`).
    RefusalDetail,
}

/// Two-arm boundary admission outcome for [`RedirectErrorCauseKind`].
pub type RedirectErrorCauseKindReturn = Result<RedirectErrorCauseKind, RedirectErrorAdmissionError>;

/// Closed family-level refusal classification for instrumentation events and diagnostics (`SI-07`, `IC-06`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectRefusalKind {
    /// Input, execution-key, or output receipt form refusal (`"receipt_form_refusal"`, tag `1`).
    ReceiptFormRefusal,
    /// Request targeted an unselected [`crate::declaration::RedirectIdentifier`] (`"unselected_identifier"`, tag `2`).
    UnselectedIdentifier,
    /// Settled data-only failure replayed from durable idempotency store (`"replayed_failure"`, tag `3`).
    ReplayedFailure,
    /// Concurrent caller holds a live unexpired lease for the execution key (`"live_lease_conflict"`, tag `4`).
    LiveLeaseConflict,
    /// Retry key matched an existing record whose `InputFingerprint` disagreed (`"key_payload_mismatch"`, tag `5`).
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased (`"already_claimed_single_use_output"`, tag `6`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission outcome for [`RedirectRefusalKind`].
pub type RedirectRefusalKindReturn = Result<RedirectRefusalKind, RedirectErrorAdmissionError>;

/// Closed receipt-slot identifier replacing raw slot strings on `ReceiptFormRefusal` (`IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-06, BRANCH-RECEIPT-SLOT-INPUT-SLOT-ROUND-TRIP, BRANCH-RECEIPT-SLOT-NON-INPUT-NONE
/// // Contract: RedirectReceiptSlot bijectively maps RedirectInputSlot onto Input* variants and returns None for execution-key and output slots.
/// // Arrange: RedirectInputSlot::ConsentNonce and RedirectReceiptSlot::OutputBackupSnapshot.
/// // Act: convert ConsentNonce via from_input_slot and inspect as_input_slot on both slots.
/// // Assert: InputConsentNonce projects back to Some(RedirectInputSlot::ConsentNonce) while OutputBackupSnapshot returns None.
/// use redirect_port::declaration::RedirectInputSlot;
/// use redirect_port::error::RedirectReceiptSlot;
///
/// // Arrange
/// let input_slot = RedirectInputSlot::ConsentNonce;
/// let output_slot = RedirectReceiptSlot::OutputBackupSnapshot;
///
/// // Act
/// let receipt_slot = RedirectReceiptSlot::from_input_slot(input_slot);
/// let round_tripped = receipt_slot.as_input_slot();
/// let output_projection = output_slot.as_input_slot();
///
/// // Assert
/// assert_eq!(receipt_slot, RedirectReceiptSlot::InputConsentNonce);
/// assert_eq!(round_tripped, Some(RedirectInputSlot::ConsentNonce));
/// assert_eq!(output_projection, None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectReceiptSlot {
    /// Execution idempotency-key scope validation slot (`"execution_idempotency_scope"`, tag `1`).
    ExecutionIdempotencyScope,
    /// Input scope-target slot (`"input_scope_target"`, tag `2`, corresponding to [`crate::declaration::RedirectInputSlot::ScopeTarget`]).
    InputScopeTarget,
    /// Input consent-nonce slot (`"input_consent_nonce"`, tag `3`, corresponding to [`crate::declaration::RedirectInputSlot::ConsentNonce`]).
    InputConsentNonce,
    /// Input prior-snapshot slot (`"input_prior_snapshot"`, tag `4`, corresponding to [`crate::declaration::RedirectInputSlot::PriorSnapshot`]).
    InputPriorSnapshot,
    /// Output operation slot (`"output_operation"`, tag `5`).
    OutputOperation,
    /// Output active-scope slot (`"output_active_scope"`, tag `6`).
    OutputActiveScope,
    /// Output backup-snapshot slot (`"output_backup_snapshot"`, tag `7`).
    OutputBackupSnapshot,
}

/// Two-arm boundary admission outcome for [`RedirectReceiptSlot`].
pub type RedirectReceiptSlotReturn = Result<RedirectReceiptSlot, RedirectErrorAdmissionError>;

/// Secret-free boundary admission error returned when text or `u8` tag decoding fails for a closed identifier in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectErrorAdmissionError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: RedirectErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` tag was reserved zero (`0_u8`) or exceeded `domain`'s declared tag ceiling.
    OutOfRangeIdentifierTag {
        /// Closed identifier domain that rejected `tag`.
        domain: RedirectErrorDomain,
        /// Rejected `u8` tag value.
        tag: u8,
    },
}
