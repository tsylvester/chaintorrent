//! Public closed error domains, failure dispositions, refusal details, opaque member-error cause, move-only [`FirewallError`], and construction error surface for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::secret_wrapper::KeyedDigest;

use crate::declaration::{FirewallDeclarationError, FirewallIdentifier, FirewallPresenceNonce};

/// Closed identifier naming every unit identifier domain in [`super`] for typed unknown-name refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallErrorDomain {
    Domain,
    Disposition,
    PreEffectDisposition,
    PostCustodyDisposition,
    CauseKind,
    RefusalKind,
    ReceiptSlot,
    RecoveryAction,
}

/// Two-arm boundary admission return type for [`FirewallErrorDomain`].
pub type FirewallErrorDomainAdmissionReturn =
    Result<FirewallErrorDomain, FirewallErrorConstructionError>;

/// Concrete-independent host firewall failure disposition classifying every failure without enumerating concrete or OS-vendor variants (`SI-19`, `ST-06`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DISPOSITION-PRE-EFFECT-NARROW-AND-WIDEN, BRANCH-DISPOSITION-POST-CUSTODY-NARROW-AND-WIDEN
/// // Contract: FirewallDisposition round-trips canonical spellings, refuses unknown names with FirewallErrorDomain::Disposition, and partitions pre-effect recovery from post-custody states.
/// // Arrange: FirewallDisposition::PreEffectFailure and FirewallDisposition::SettledPostEffectFailure.
/// // Act: inspect canonical spelling, admit known and unknown spellings, and narrow and widen both dispositions.
/// // Assert: PreEffectFailure renders "pre_effect_failure", admits single-use recovery, narrows to PreEffect, and widens back to PreEffectFailure; SettledPostEffectFailure forbids recovery, narrows to PostCustody, and widens back to SettledPostEffectFailure; unknown names return UnknownIdentifierName.
/// use firewall_port::error::{
///     FirewallDisposition, FirewallDispositionNarrowing, FirewallErrorConstructionError,
///     FirewallErrorDomain, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
/// };
///
/// // Arrange
/// let pre = FirewallDisposition::PreEffectFailure;
/// let post = FirewallDisposition::SettledPostEffectFailure;
///
/// // Act
/// let pre_name = pre.name();
/// let admitted = FirewallDisposition::try_from_name("pre_effect_failure")?;
/// let rejected = FirewallDisposition::try_from_name("vendor_timeout");
/// let pre_narrowed = pre.into_narrowing();
/// let post_narrowed = post.into_narrowing();
/// let pre_widened = FirewallPreEffectDisposition::PreEffectFailure.into_disposition();
/// let post_widened = FirewallPostCustodyDisposition::SettledPostEffectFailure.into_disposition();
///
/// // Assert
/// assert_eq!(pre_name, "pre_effect_failure");
/// assert_eq!(admitted, FirewallDisposition::PreEffectFailure);
/// assert_eq!(
///     rejected,
///     Err(FirewallErrorConstructionError::UnknownIdentifierName {
///         domain: FirewallErrorDomain::Disposition,
///         unrecognized_name: "vendor_timeout".to_owned(),
///     })
/// );
/// assert!(pre.admits_single_use_recovery());
/// assert!(!post.admits_single_use_recovery());
/// assert_eq!(
///     pre_narrowed,
///     FirewallDispositionNarrowing::PreEffect(FirewallPreEffectDisposition::PreEffectFailure)
/// );
/// assert_eq!(
///     post_narrowed,
///     FirewallDispositionNarrowing::PostCustody(
///         FirewallPostCustodyDisposition::SettledPostEffectFailure
///     )
/// );
/// assert_eq!(pre_widened, FirewallDisposition::PreEffectFailure);
/// assert_eq!(post_widened, FirewallDisposition::SettledPostEffectFailure);
/// # Ok::<(), FirewallErrorConstructionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallDisposition {
    ValueRefusal,
    PreEffectFailure,
    SettledPostEffectFailure,
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`FirewallDisposition`].
pub type FirewallDispositionAdmissionReturn =
    Result<FirewallDisposition, FirewallErrorConstructionError>;

/// Narrowed pre-effect failure disposition subset admitting single-use input recovery prior to durable store custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPreEffectDisposition {
    ValueRefusal,
    PreEffectFailure,
}

/// Two-arm boundary admission return type for [`FirewallPreEffectDisposition`].
pub type FirewallPreEffectDispositionAdmissionReturn =
    Result<FirewallPreEffectDisposition, FirewallErrorConstructionError>;

/// Narrowed post-custody failure disposition subset forbidding unconsumed single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPostCustodyDisposition {
    SettledPostEffectFailure,
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`FirewallPostCustodyDisposition`].
pub type FirewallPostCustodyDispositionAdmissionReturn =
    Result<FirewallPostCustodyDisposition, FirewallErrorConstructionError>;

/// Closed narrowing sum partitioning [`FirewallDisposition`] into pre-effect recovery-admitting vs post-custody subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallDispositionNarrowing {
    PreEffect(FirewallPreEffectDisposition),
    PostCustody(FirewallPostCustodyDisposition),
}

/// Closed identifier distinguishing opaque member error sources from closed family-level refusal details.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallCauseKind {
    MemberSource,
    RefusalDetail,
}

/// Two-arm boundary admission return type for [`FirewallCauseKind`].
pub type FirewallCauseKindAdmissionReturn =
    Result<FirewallCauseKind, FirewallErrorConstructionError>;

/// Closed family-level refusal classification carrying zero concrete-specific variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallRefusalKind {
    ReceiptFormRefusal,
    UnselectedIdentifier,
    ReplayedFailure,
    LiveLeaseConflict,
    KeyPayloadMismatch,
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return type for [`FirewallRefusalKind`].
pub type FirewallRefusalKindAdmissionReturn =
    Result<FirewallRefusalKind, FirewallErrorConstructionError>;

/// Closed receipt-target slot identifier naming the exact input, cross-slot, plan, or envelope target that failed acceptance or receipt decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallReceiptSlot {
    RuleSpec,
    PresenceAuthorization,
    CrossSlotRelation,
    StagePlanParameters,
    InvocationEnvelope,
}

/// Two-arm boundary admission return type for [`FirewallReceiptSlot`].
pub type FirewallReceiptSlotAdmissionReturn =
    Result<FirewallReceiptSlot, FirewallErrorConstructionError>;

/// Closed consent-preserving recovery-action identifier guiding operator diagnostics without suggesting insecure firewall bypasses (`SI-19`, `XA-04@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallRecoveryAction {
    ReverifyConsentedRuleInput,
    CheckConfiguredAdapterSelection,
    RetryPreEffectWithRecoveredInputs,
    AwaitActiveLeaseOrReconcile,
    InspectSettledOutcomeOrCompensate,
}

/// Two-arm boundary admission return type for [`FirewallRecoveryAction`].
pub type FirewallRecoveryActionAdmissionReturn =
    Result<FirewallRecoveryAction, FirewallErrorConstructionError>;

/// Narrowed non-replay family-level refusal detail excluding [`FirewallRefusalDetail::ReplayedFailure`] by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallPreEffectRefusalDetail {
    ReceiptFormRefusal { slot: FirewallReceiptSlot },
    UnselectedIdentifier { identifier: FirewallIdentifier },
    LiveLeaseConflict,
    KeyPayloadMismatch,
    AlreadyClaimedSingleUseOutput,
}

/// Closed family-level refusal detail covering receipt refusal, member selection, data-only replayed failure, lease conflict, key mismatch, and single-use claim exhaustion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallRefusalDetail {
    ReceiptFormRefusal { slot: FirewallReceiptSlot },
    UnselectedIdentifier { identifier: FirewallIdentifier },
    ReplayedFailure { outcome: ObservedSettlementOutcome },
    LiveLeaseConflict,
    KeyPayloadMismatch,
    AlreadyClaimedSingleUseOutput,
}

/// Closed narrowing sum partitioning [`FirewallRefusalDetail`] into non-replay refusal details vs settled data-only [`ObservedSettlementOutcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallRefusalDetailNarrowing {
    PreEffect(FirewallPreEffectRefusalDetail),
    ReplayedFailure(ObservedSettlementOutcome),
}

/// Uniquely owned thread-safe opaque member error boxed across the `firewall-port` family boundary.
pub type BoxedFirewallMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Optional shared borrow of a thread-safe opaque member error held inside [`FirewallErrorCause`] or [`FirewallError`].
pub type FirewallMemberSourceBorrow<'a> =
    Option<&'a (dyn std::error::Error + Send + Sync + 'static)>;

/// Optional standard error source borrow returned by [`std::error::Error::source`] on [`FirewallError`].
pub type FirewallStdErrorSourceBorrow<'a> = Option<&'a (dyn std::error::Error + 'static)>;

/// Closed family-error cause pairing either a uniquely owned opaque member source or a closed [`FirewallRefusalDetail`].
#[derive(Debug)]
pub enum FirewallErrorCause {
    MemberSource(BoxedFirewallMemberError),
    RefusalDetail(FirewallRefusalDetail),
}

/// Private closed-sum storage making unconsumed single-use presence material unrepresentable on post-custody and replayed-failure states.
pub(super) enum FirewallErrorState {
    PreEffectMember {
        disposition: FirewallPreEffectDisposition,
        member_source: BoxedFirewallMemberError,
        unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
    },
    PostCustodyMember {
        disposition: FirewallPostCustodyDisposition,
        member_source: BoxedFirewallMemberError,
    },
    PreEffectRefusal {
        disposition: FirewallPreEffectDisposition,
        detail: FirewallRefusalDetail,
        unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
    },
    PostCustodyRefusal {
        disposition: FirewallPostCustodyDisposition,
        detail: FirewallRefusalDetail,
    },
    ReplayedFailure {
        disposition: FirewallDisposition,
        detail: FirewallRefusalDetail,
    },
}

/// Move-only, uniquely owned thread-safe family error pairing concrete-independent dispositions, opaque member-source downcasting, closed refusal details, and pre-effect single-use presence recovery behind uniquely owned `Box<FirewallErrorState>` storage (`SI-19`, `ST-06`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-FROM-PRE-EFFECT-REFUSAL@v2, BRANCH-ERROR-INSPECT-REFUSAL-DETAIL, BRANCH-ERROR-RECOVERY-ACTION-CLASSIFICATION, BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-PRESENCE-REFUSED
/// // Contract: FirewallError maintains a pointer-sized stack footprint (< 128 bytes) via uniquely owned Box<FirewallErrorState>, carries unconsumed FirewallPresenceNonce on pre-effect refusals for by-value recovery, and refuses unconsumed presence material on post-custody dispositions.
/// // Arrange: a 32-byte FirewallPresenceNonce and a pre-effect ReceiptFormRefusal for RuleSpec.
/// // Act: inspect size_of::<FirewallError>(), construct FirewallError via from_pre_effect_refusal, inspect disposition, refusal_detail, presence status, and recovery_action, move out the unconsumed nonce, and attempt try_new with SettledPostEffectFailure plus that nonce.
/// // Assert: FirewallError is pointer-sized (< 128 bytes); pre-effect error reports ValueRefusal, ReceiptFormRefusal { slot: RuleSpec }, present unconsumed nonce, and ReverifyConsentedRuleInput, returns Some(nonce) by value, and post-custody try_new fails with UnconsumedPresenceOnPostCustodyDisposition.
/// use firewall_port::declaration::{
///     FIREWALL_PRESENCE_NONCE_BYTES, FirewallDeclarationError, FirewallInputSlot,
///     FirewallPresenceNonce, FirewallPresenceNonceConstructorParams,
///     FirewallPresenceSlotFormDescriptor,
/// };
/// use firewall_port::error::{
///     FirewallDisposition, FirewallError, FirewallErrorCause, FirewallErrorConstructionError,
///     FirewallErrorConstructorParams, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
///     FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams, FirewallReceiptSlot,
///     FirewallRecoveryAction, FirewallRefusalDetail,
/// };
///
/// // Arrange
/// let nonce = FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams {
///     slot_form: FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32,
///     nonce_bytes: vec![0x5A_u8; FIREWALL_PRESENCE_NONCE_BYTES],
/// })?;
/// let slot = FirewallReceiptSlot::from_input_slot(FirewallInputSlot::RuleSpec);
///
/// // Act
/// let error_size = std::mem::size_of::<FirewallError>();
/// let pre_error = FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
///     disposition: FirewallPreEffectDisposition::ValueRefusal,
///     detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot },
///     unconsumed_presence_nonce: Some(nonce),
/// });
/// let disposition = pre_error.disposition();
/// let refusal_detail = pre_error.refusal_detail().cloned();
/// let has_nonce = pre_error.has_unconsumed_presence_nonce();
/// let action = pre_error.recovery_action();
/// let recovered_nonce = pre_error.into_unconsumed_presence_nonce();
/// let recovered_present = recovered_nonce.is_some();
/// let post_attempt = FirewallError::try_new(FirewallErrorConstructorParams {
///     disposition: FirewallDisposition::SettledPostEffectFailure,
///     cause: FirewallErrorCause::RefusalDetail(FirewallRefusalDetail::KeyPayloadMismatch),
///     unconsumed_presence_nonce: recovered_nonce,
/// });
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert_eq!(disposition, FirewallDisposition::ValueRefusal);
/// assert_eq!(
///     refusal_detail,
///     Some(FirewallRefusalDetail::ReceiptFormRefusal { slot })
/// );
/// assert!(has_nonce);
/// assert_eq!(action, FirewallRecoveryAction::ReverifyConsentedRuleInput);
/// assert!(recovered_present);
/// assert_eq!(
///     post_attempt,
///     Err(
///         FirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
///             disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
///         }
///     )
/// );
/// # Ok::<(), FirewallDeclarationError>(())
/// ```
pub struct FirewallError {
    pub(super) state: Box<FirewallErrorState>,
}

/// Fallible boundary constructor parameters for [`FirewallError::try_new`].
#[derive(Debug)]
pub struct FirewallErrorConstructorParams {
    pub disposition: FirewallDisposition,
    pub cause: FirewallErrorCause,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Two-arm fallible boundary construction return type for [`FirewallError::try_new`].
pub type FirewallErrorTryNewReturn = Result<FirewallError, FirewallErrorConstructionError>;

/// Single-struct parameters for infallible pre-effect member-source construction via [`FirewallError::from_pre_effect_member`].
#[derive(Debug)]
pub struct FirewallPreEffectMemberParams {
    pub disposition: FirewallPreEffectDisposition,
    pub member_source: BoxedFirewallMemberError,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for infallible post-custody member-source construction via [`FirewallError::from_post_custody_member`].
#[derive(Debug)]
pub struct FirewallPostCustodyMemberParams {
    pub disposition: FirewallPostCustodyDisposition,
    pub member_source: BoxedFirewallMemberError,
}

/// Single-struct parameters for infallible pre-effect family-refusal construction via [`FirewallError::from_pre_effect_refusal`].
#[derive(Debug)]
pub struct FirewallPreEffectRefusalParams {
    pub disposition: FirewallPreEffectDisposition,
    pub detail: FirewallPreEffectRefusalDetail,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Single-struct parameters for infallible post-custody family-refusal construction via [`FirewallError::from_post_custody_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPostCustodyRefusalParams {
    pub disposition: FirewallPostCustodyDisposition,
    pub detail: FirewallPreEffectRefusalDetail,
}

/// Single-struct parameters for infallible replayed-failure construction via [`FirewallError::from_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallReplayedFailureParams {
    pub disposition: FirewallDisposition,
    pub outcome: ObservedSettlementOutcome,
}

/// Non-consuming `KMAC256` fingerprinting parameters for [`FirewallError::unconsumed_presence_keyed_digest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FirewallUnconsumedDigestParams<'a> {
    pub digest_key: &'a [u8],
    pub context: &'a [u8],
}

/// Two-arm non-consuming `KMAC256` digest return type for [`FirewallError::unconsumed_presence_keyed_digest`].
pub type FirewallUnconsumedDigestReturn = Result<Option<KeyedDigest>, FirewallDeclarationError>;

/// Owned decomposition returned by [`FirewallError::into_parts`] moving disposition, cause, and any unconsumed [`FirewallPresenceNonce`] out by value.
#[derive(Debug)]
pub struct FirewallErrorParts {
    pub disposition: FirewallDisposition,
    pub cause: FirewallErrorCause,
    pub unconsumed_presence_nonce: Option<FirewallPresenceNonce>,
}

/// Uniquely owned boundary construction error for [`super`] identifier admission and [`FirewallError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallErrorConstructionError {
    UnknownIdentifierName {
        domain: FirewallErrorDomain,
        unrecognized_name: String,
    },
    UnconsumedPresenceOnPostCustodyDisposition {
        disposition: FirewallPostCustodyDisposition,
    },
    UnconsumedPresenceOnReplayedFailure,
}
