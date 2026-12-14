//! Concrete-independent failure dispositions, boundary-slot and cause-kind identifiers, family refusal details, opaque member-source custody, and thread-safe [`EntropyError`] types for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;

use crate::declaration::EntropyIdentifier;

/// Concrete-independent operating-system entropy failure disposition.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-DISPOSITION-SPELLING, BRANCH-DISPOSITION-PRE-EFFECT-TRUE, BRANCH-DISPOSITION-PRE-EFFECT-FALSE, BRANCH-DISPOSITION-DISPLAY
/// // Contract: EntropyDisposition::name returns canonical snake-case spellings, is_pre_effect distinguishes pre-effect from post-effect/in-flight dispositions, and Display delegates to name().
/// // Arrange: PreEffectFailure and SettledPostEffectFailure failure dispositions.
/// // Act: inspect name(), is_pre_effect(), and Display formatting on both dispositions.
/// // Assert: PreEffectFailure spells "pre_effect_failure" with is_pre_effect() == true; SettledPostEffectFailure spells "settled_post_effect_failure" with is_pre_effect() == false.
/// use entropy_port::error::EntropyDisposition;
///
/// // Arrange
/// let pre_effect = EntropyDisposition::PreEffectFailure;
/// let post_effect = EntropyDisposition::SettledPostEffectFailure;
///
/// // Act
/// let pre_name = pre_effect.name();
/// let pre_flag = pre_effect.is_pre_effect();
/// let pre_display = format!("{pre_effect}");
/// let post_name = post_effect.name();
/// let post_flag = post_effect.is_pre_effect();
/// let post_display = format!("{post_effect}");
///
/// // Assert
/// assert_eq!(pre_name, "pre_effect_failure");
/// assert!(pre_flag);
/// assert_eq!(pre_display, "pre_effect_failure");
/// assert_eq!(post_name, "settled_post_effect_failure");
/// assert!(!post_flag);
/// assert_eq!(post_display, "settled_post_effect_failure");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyDisposition {
    /// Payload, receipt form, or boundary value refusal with no irreversible effect performed.
    ValueRefusal,
    /// Failure before any irreversible effect entered in-flight store custody.
    PreEffectFailure,
    /// Observed failure recorded after an irreversible effect settled.
    SettledPostEffectFailure,
    /// Failure observed while an irreversible effect remains in flight and unsettled.
    AmbiguousInFlightFailure,
}

/// Closed boundary-slot identifier for `entropy-port` input and output product slots.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-SLOT-SPELLING, BRANCH-SLOT-DISPLAY
/// // Contract: EntropySlot::name and Display map Request to "request" and RandomBytes to "random_bytes".
/// // Arrange: EntropySlot::Request and EntropySlot::RandomBytes.
/// // Act: evaluate name() and Display formatting on both slot identifiers.
/// // Assert: Request yields "request" and RandomBytes yields "random_bytes".
/// use entropy_port::error::EntropySlot;
///
/// // Arrange
/// let request_slot = EntropySlot::Request;
/// let random_bytes_slot = EntropySlot::RandomBytes;
///
/// // Act
/// let request_name = request_slot.name();
/// let random_bytes_display = format!("{random_bytes_slot}");
///
/// // Assert
/// assert_eq!(request_name, "request");
/// assert_eq!(random_bytes_slot.name(), "random_bytes");
/// assert_eq!(format!("{request_slot}"), "request");
/// assert_eq!(random_bytes_display, "random_bytes");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropySlot {
    /// Input request product slot (`"request"`).
    Request,
    /// Output secret random-byte draw product slot (`"random_bytes"`).
    RandomBytes,
}

/// Closed cause-arm identifier distinguishing an opaque member error source from a family refusal detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyCauseKind {
    /// Uniquely owned opaque concrete or adapter member error source.
    MemberSource,
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail,
}

/// Family-level refusal detail raised by `entropy-port` where no live member error source exists.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-REFUSAL-DETAIL-KIND-SPELLING, BRANCH-REFUSAL-DETAIL-DISPLAY
/// // Contract: EntropyRefusalDetail::kind_name returns canonical snake-case kind spellings and Display renders secret-free typed refusal facts.
/// // Arrange: ReceiptFormRefusal on RandomBytes and UnselectedIdentifier for EntropyIdentifier::Os.
/// // Act: inspect kind_name() and Display formatting on both refusal details.
/// // Assert: kind_name() returns "receipt_form_refusal" and "unselected_identifier", and Display formats exact slot and identifier spellings.
/// use entropy_port::declaration::EntropyIdentifier;
/// use entropy_port::error::{EntropyRefusalDetail, EntropySlot};
///
/// // Arrange
/// let slot_refusal = EntropyRefusalDetail::ReceiptFormRefusal {
///     expected_slot: EntropySlot::RandomBytes,
/// };
/// let unselected = EntropyRefusalDetail::UnselectedIdentifier {
///     identifier: EntropyIdentifier::Os,
/// };
///
/// // Act
/// let slot_kind = slot_refusal.kind_name();
/// let slot_message = format!("{slot_refusal}");
/// let unselected_kind = unselected.kind_name();
/// let unselected_message = format!("{unselected}");
///
/// // Assert
/// assert_eq!(slot_kind, "receipt_form_refusal");
/// assert_eq!(
///     slot_message,
///     "entropy receipt form refusal on slot random_bytes"
/// );
/// assert_eq!(unselected_kind, "unselected_identifier");
/// assert_eq!(
///     unselected_message,
///     "unselected entropy member identifier os"
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntropyRefusalDetail {
    /// Boundary product form or receipt failed slot acceptance or receipt validation on `expected_slot`.
    ReceiptFormRefusal {
        /// Typed boundary slot whose form descriptor or receipt encoding was refused.
        expected_slot: EntropySlot,
    },
    /// Call requested an [`EntropyIdentifier`] not admitted by the active plan selection.
    UnselectedIdentifier {
        /// Typed member identifier that was not selected.
        identifier: EntropyIdentifier,
    },
    /// Idempotency replay encountered a recorded data-only settlement failure outcome.
    ReplayedFailure {
        /// Data-only [`SettlementOutcomeEnvelope`] replayed without stored error objects or error codes.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Another execution currently holds a live lease for the stage idempotency key.
    LiveLeaseConflict,
    /// Re-presented stage idempotency key carried an input fingerprint differing from the recorded payload.
    KeyPayloadMismatch,
    /// Single-use claim-once output slot was already claimed and erased on a prior delivery.
    AlreadyClaimedSingleUseOutput,
}

/// Uniquely owned, thread-safe opaque concrete or adapter member error source.
pub type OpaqueEntropyMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed cause union pairing an opaque member error source or a family-level refusal detail.
#[derive(Debug)]
pub enum EntropyErrorCause {
    /// Uniquely owned opaque member error raised by an `entropy-port` concrete or adapter.
    MemberSource(OpaqueEntropyMemberError),
    /// Closed family-level refusal detail where no live member error source exists.
    RefusalDetail(EntropyRefusalDetail),
}

/// Typed constructor input pairing an [`EntropyDisposition`] with an [`EntropyErrorCause`] for [`EntropyError::new`].
#[derive(Debug)]
pub struct EntropyErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: EntropyDisposition,
    /// Uniquely owned opaque member source or closed family refusal detail.
    pub cause: EntropyErrorCause,
}

/// Typed constructor input pairing an [`EntropyDisposition`] with a concrete or adapter member error `E` for [`EntropyError::from_member_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyMemberSourceParams<E> {
    /// Concrete-independent failure disposition.
    pub disposition: EntropyDisposition,
    /// Concrete or adapter member error moved into uniquely owned opaque custody.
    pub source: E,
}

/// Typed constructor input pairing an [`EntropyDisposition`] with an [`EntropyRefusalDetail`] for [`EntropyError::from_refusal_detail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntropyRefusalParams {
    /// Concrete-independent failure disposition.
    pub disposition: EntropyDisposition,
    /// Closed family-level refusal detail.
    pub detail: EntropyRefusalDetail,
}

/// Uniquely owned, thread-safe `entropy-port` family error pairing an [`EntropyDisposition`] with an opaque member error source or [`EntropyRefusalDetail`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ERROR-FROM-MEMBER-SOURCE, BRANCH-ERROR-INSPECT-DISPOSITION, BRANCH-ERROR-INSPECT-CAUSE-KIND, BRANCH-ERROR-INSPECT-HAS-MEMBER-SOURCE-TRUE, BRANCH-ERROR-RECOVER-MEMBER-SOURCE-TYPE-MATCH, BRANCH-ERROR-EQ-BOTH-MEMBER-SOURCES, BRANCH-ERROR-STD-SOURCE-MEMBER
/// // Contract: EntropyError::from_member_source boxes an opaque member error, compares equal across outer disposition and cause arm, and recovers the concrete error by reference.
/// // Arrange: two PreEffectFailure EntropyMemberSourceParams carrying distinct member errors.
/// // Act: construct both EntropyError values, compare outer equality, downcast the first member source, and inspect std::error::Error::source.
/// // Assert: outer errors compare equal, disposition is PreEffectFailure, cause_kind is MemberSource, downcast recovers &ZeroDrawByteLength, and Error::source is Some.
/// use std::error::Error;
/// use entropy_port::declaration::EntropyDeclarationError;
/// use entropy_port::error::{
///     EntropyCauseKind, EntropyDisposition, EntropyError, EntropyMemberSourceParams,
/// };
///
/// // Arrange
/// let first = EntropyError::from_member_source(EntropyMemberSourceParams {
///     disposition: EntropyDisposition::PreEffectFailure,
///     source: EntropyDeclarationError::ZeroDrawByteLength,
/// });
/// let second = EntropyError::from_member_source(EntropyMemberSourceParams {
///     disposition: EntropyDisposition::PreEffectFailure,
///     source: EntropyDeclarationError::UnknownIdentifierSpelling,
/// });
///
/// // Act
/// let recovered = first.downcast_member_source::<EntropyDeclarationError>();
/// let std_source = first.source();
///
/// // Assert
/// assert_eq!(first, second);
/// assert_eq!(first.disposition(), EntropyDisposition::PreEffectFailure);
/// assert_eq!(first.cause_kind(), EntropyCauseKind::MemberSource);
/// assert!(first.has_member_source());
/// assert_eq!(first.refusal_detail(), None);
/// assert_eq!(recovered, Some(&EntropyDeclarationError::ZeroDrawByteLength));
/// assert!(std_source.is_some());
/// ```
///
/// ```
/// // Covers: CR-05, BRANCH-ERROR-FROM-REFUSAL-DETAIL, BRANCH-ERROR-INSPECT-HAS-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-NO-MEMBER-SOURCE, BRANCH-ERROR-FORMAT-REFUSAL-DETAIL, BRANCH-ERROR-STD-SOURCE-REFUSAL-DETAIL
/// // Contract: EntropyError::from_refusal_detail carries a closed family refusal detail with no lower std::error::Error source and renders secret-free diagnostics.
/// // Arrange: ValueRefusal EntropyRefusalParams carrying ReceiptFormRefusal on RandomBytes.
/// // Act: construct EntropyError, inspect refusal_detail, attempt member-source recovery, format Display, and check Error::source.
/// // Assert: refusal_detail matches Some(&ReceiptFormRefusal), member_source and Error::source are None, and Display renders the canonical refusal message.
/// use std::error::Error;
/// use entropy_port::declaration::EntropyDeclarationError;
/// use entropy_port::error::{
///     EntropyCauseKind, EntropyDisposition, EntropyError, EntropyRefusalDetail,
///     EntropyRefusalParams, EntropySlot,
/// };
///
/// // Arrange
/// let err = EntropyError::from_refusal_detail(EntropyRefusalParams {
///     disposition: EntropyDisposition::ValueRefusal,
///     detail: EntropyRefusalDetail::ReceiptFormRefusal {
///         expected_slot: EntropySlot::RandomBytes,
///     },
/// });
///
/// // Act
/// let message = format!("{err}");
/// let downcast = err.downcast_member_source::<EntropyDeclarationError>();
///
/// // Assert
/// assert_eq!(err.cause_kind(), EntropyCauseKind::RefusalDetail);
/// assert!(!err.has_member_source());
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&EntropyRefusalDetail::ReceiptFormRefusal {
///         expected_slot: EntropySlot::RandomBytes,
///     })
/// );
/// assert!(err.member_source().is_none());
/// assert_eq!(downcast, None);
/// assert!(err.source().is_none());
/// assert_eq!(
///     message,
///     "entropy error (value_refusal): entropy receipt form refusal on slot random_bytes"
/// );
/// ```
pub struct EntropyError {
    pub(super) disposition: EntropyDisposition,
    pub(super) cause: EntropyErrorCause,
}
