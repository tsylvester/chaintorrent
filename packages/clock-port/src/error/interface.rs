//! Public failure-disposition, slot, refusal-kind, refusal-detail, opaque member-source, and [`ClockError`] surface for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;

use crate::declaration::ClockIdentifier;

/// Uniquely owned thread-safe opaque concrete or adapter member error source (`zero Arc`, `zero Rc`, `zero Box<dyn Any>`).
pub type OpaqueClockMemberError = Box<dyn Error + Send + Sync + 'static>;

/// Shared reference to a thread-safe opaque concrete or adapter member error source.
pub type BorrowedClockMemberError<'a> = &'a (dyn Error + Send + Sync + 'static);

/// Closed concrete-independent failure disposition classifying `clock-port` errors across the uniform family failure surface.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-CLOCK-DISPOSITION-SPELLING
/// // Contract: ClockDisposition::name maps each closed failure disposition variant to its canonical snake-case spelling.
/// // Arrange: ClockDisposition::ValueRefusal and ClockDisposition::PreEffectFailure.
/// // Act: render canonical spellings via ClockDisposition::name.
/// // Assert: ValueRefusal renders "value_refusal" and PreEffectFailure renders "pre_effect_failure".
/// use clock_port::error::ClockDisposition;
///
/// // Arrange
/// let value_refusal = ClockDisposition::ValueRefusal;
/// let pre_effect = ClockDisposition::PreEffectFailure;
///
/// // Act
/// let value_refusal_name = value_refusal.name();
/// let pre_effect_name = pre_effect.name();
///
/// // Assert
/// assert_eq!(value_refusal_name, "value_refusal");
/// assert_eq!(pre_effect_name, "pre_effect_failure");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockDisposition {
    /// Post-admission form, authority-scope, invocation-envelope, or payload refusal with zero irreversible effect performed.
    ValueRefusal,
    /// Elapsed operational deadline, pre-completion cancellation, or OS clock/timer fault before any irreversible effect.
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled on external state.
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled.
    AmbiguousInFlightFailure,
}

/// Closed two-slot boundary product-slot identifier for `clock-port` receipt acceptance refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BRANCH-CLOCK-PRODUCT-SLOT-SPELLING
/// // Contract: ClockProductSlot::name returns the canonical slot constants from clock_port::declaration.
/// // Arrange: ClockProductSlot::RequestInput and ClockProductSlot::TimestampOutput.
/// // Act: render both slot spellings via ClockProductSlot::name.
/// // Assert: RequestInput renders CLOCK_REQUEST_INPUT_SLOT ("clock_request") and TimestampOutput renders CLOCK_TIMESTAMP_OUTPUT_SLOT ("clock_timestamp").
/// use clock_port::declaration::{CLOCK_REQUEST_INPUT_SLOT, CLOCK_TIMESTAMP_OUTPUT_SLOT};
/// use clock_port::error::ClockProductSlot;
///
/// // Arrange
/// let input_slot = ClockProductSlot::RequestInput;
/// let output_slot = ClockProductSlot::TimestampOutput;
///
/// // Act
/// let input_name = input_slot.name();
/// let output_name = output_slot.name();
///
/// // Assert
/// assert_eq!(input_name, "clock_request");
/// assert_eq!(input_name, CLOCK_REQUEST_INPUT_SLOT);
/// assert_eq!(output_name, "clock_timestamp");
/// assert_eq!(output_name, CLOCK_TIMESTAMP_OUTPUT_SLOT);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockProductSlot {
    /// Input request product slot ([`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`], `"clock_request"`).
    RequestInput,
    /// Output timestamp product slot ([`crate::declaration::CLOCK_TIMESTAMP_OUTPUT_SLOT`], `"clock_timestamp"`).
    TimestampOutput,
}

/// Copyable closed identifier classifying each [`ClockRefusalDetail`] variant for structured instrumentation events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClockRefusalKind {
    /// Received input form, authority scope, invocation envelope, or emitted output form failed family receipt acceptance.
    ReceiptFormRefusal,
    /// Requested [`ClockIdentifier`] is absent from the family call's wired port table.
    UnselectedIdentifier,
    /// Retry encountered a settled failure outcome record.
    ReplayedFailure,
    /// Retry encountered an unsettled live in-flight lease grant.
    LiveLeaseConflict,
    /// Retry reused an existing idempotency key with a divergent `InputFingerprint`.
    KeyPayloadMismatch,
    /// Duplicate claim against an already-delivered single-use settled output slot.
    AlreadyClaimedSingleUseOutput,
}

/// Closed family-level refusal detail carrying failure causes where no live concrete or adapter member error exists.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BRANCH-CLOCK-REFUSAL-DETAIL-KIND, BRANCH-CLOCK-REFUSAL-KIND-SPELLING
/// // Contract: ClockRefusalDetail::kind classifies each closed refusal detail into its copyable ClockRefusalKind with canonical spelling.
/// // Arrange: ReceiptFormRefusal on RequestInput and UnselectedIdentifier for ClockIdentifier::OsClock.
/// // Act: classify both details via ClockRefusalDetail::kind and read each kind's canonical spelling via ClockRefusalKind::name.
/// // Assert: kinds equal ReceiptFormRefusal ("receipt_form_refusal") and UnselectedIdentifier ("unselected_identifier").
/// use clock_port::declaration::ClockIdentifier;
/// use clock_port::error::{ClockProductSlot, ClockRefusalDetail, ClockRefusalKind};
///
/// // Arrange
/// let form_refusal = ClockRefusalDetail::ReceiptFormRefusal {
///     expected_slot: ClockProductSlot::RequestInput,
/// };
/// let unselected = ClockRefusalDetail::UnselectedIdentifier {
///     identifier: ClockIdentifier::OsClock,
/// };
///
/// // Act
/// let form_kind = form_refusal.kind();
/// let unselected_kind = unselected.kind();
///
/// // Assert
/// assert_eq!(form_kind, ClockRefusalKind::ReceiptFormRefusal);
/// assert_eq!(form_kind.name(), "receipt_form_refusal");
/// assert_eq!(unselected_kind, ClockRefusalKind::UnselectedIdentifier);
/// assert_eq!(unselected_kind.name(), "unselected_identifier");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClockRefusalDetail {
    /// Received input form, required authority scope, invocation envelope, or emitted output form failed family receipt acceptance before decode.
    ReceiptFormRefusal {
        /// Boundary slot on which receipt acceptance refused the invocation or output product.
        expected_slot: ClockProductSlot,
    },
    /// Requested [`ClockIdentifier`] is absent from the family call's wired port table.
    UnselectedIdentifier {
        /// Unwired member identifier requested by the caller.
        identifier: ClockIdentifier,
    },
    /// Retry against a settled failure record carrying the additive-versioned data-only [`SettlementOutcomeEnvelope`].
    ReplayedFailure {
        /// Data-only settled outcome envelope holding zero stored errors, error codes, or raw secrets.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Retry encountered an unsettled live in-flight lease grant.
    LiveLeaseConflict,
    /// Retry reused an existing idempotency key with a divergent `InputFingerprint`.
    KeyPayloadMismatch,
    /// Duplicate claim against an already-delivered single-use settled output slot.
    AlreadyClaimedSingleUseOutput,
}

/// Closed family-level cause carrying either a uniquely owned opaque member error or a family-level [`ClockRefusalDetail`].
#[derive(Debug)]
pub enum ClockErrorCause {
    /// Uniquely owned concrete or adapter member error carried unchanged behind [`OpaqueClockMemberError`].
    MemberSource(OpaqueClockMemberError),
    /// Closed family-level [`ClockRefusalDetail`] where no live member error exists.
    RefusalDetail(ClockRefusalDetail),
}

/// Constructor parameters consumed by [`ClockError::new`].
#[derive(Debug, PartialEq, Eq)]
pub struct ClockErrorConstructorParams {
    /// Concrete-independent failure disposition for this error.
    pub disposition: ClockDisposition,
    /// Uniquely owned opaque member error source or closed family-level [`ClockRefusalDetail`].
    pub cause: ClockErrorCause,
}

/// Uniquely owned, thread-safe, secret-free `clock-port` family error omitting `Clone` and carrying zero `Arc` or `Rc`.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-CLOCK-CAUSE-FROM-MEMBER-ERROR, BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-NONE, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-SOME, BRANCH-CLOCK-ERROR-DOWNCAST-MATCH, BRANCH-CLOCK-ERROR-DOWNCAST-TYPE-MISMATCH, BRANCH-CLOCK-CAUSE-EQ-BOTH-MEMBER-SOURCES, BRANCH-CLOCK-ERROR-EQ-CAUSE-EVALUATED, BRANCH-CLOCK-ERROR-DISPLAY-MEMBER-SOURCE, BRANCH-CLOCK-ERROR-SOURCE-MEMBER
/// // Contract: ClockError::new boxes a member error into an opaque thread-safe source recoverable by reference via downcast_member_source and Error::source while stopping outer PartialEq at the opaque source boundary.
/// // Arrange: two PreEffectFailure ClockError instances wrapping distinct ClockDeclarationError variants.
/// // Act: inspect disposition, refusal_detail, member_source, matched and mismatched downcasts, outer equality, Display text, and std::error::Error::source.
/// // Assert: outer errors compare equal, downcast_member_source recovers Some(&ClockDeclarationError::ZeroRetryDelay), mismatched io::Error downcast returns None, Display includes "pre_effect_failure" and member Display text, and Error::source downcasts to the member error.
/// use std::error::Error;
/// use clock_port::declaration::ClockDeclarationError;
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
/// };
///
/// // Arrange
/// let first_error = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::PreEffectFailure,
///     cause: ClockErrorCause::from_member_error(ClockDeclarationError::ZeroRetryDelay),
/// });
/// let second_error = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::PreEffectFailure,
///     cause: ClockErrorCause::from_member_error(
///         ClockDeclarationError::TimestampArithmeticOverflow,
///     ),
/// });
///
/// // Act
/// let disposition = first_error.disposition();
/// let refusal_detail = first_error.refusal_detail();
/// let member_source = first_error.member_source();
/// let matched_downcast = first_error.downcast_member_source::<ClockDeclarationError>();
/// let mismatched_downcast = first_error.downcast_member_source::<std::io::Error>();
/// let rendered = first_error.to_string();
/// let std_source = first_error
///     .source()
///     .and_then(|source| source.downcast_ref::<ClockDeclarationError>());
///
/// // Assert
/// assert_eq!(disposition, ClockDisposition::PreEffectFailure);
/// assert_eq!(refusal_detail, None);
/// assert!(member_source.is_some());
/// assert_eq!(matched_downcast, Some(&ClockDeclarationError::ZeroRetryDelay));
/// assert!(mismatched_downcast.is_none());
/// assert_eq!(first_error, second_error);
/// assert!(rendered.contains("pre_effect_failure"));
/// assert!(rendered.contains("retry delay"));
/// assert_eq!(std_source, Some(&ClockDeclarationError::ZeroRetryDelay));
/// ```
///
/// ```
/// // Covers: XA-06, BRANCH-CLOCK-ERROR-REFUSAL-DETAIL-SOME, BRANCH-CLOCK-ERROR-MEMBER-SOURCE-NONE, BRANCH-CLOCK-ERROR-DOWNCAST-REFUSAL-NONE, BRANCH-CLOCK-CAUSE-EQ-BOTH-REFUSAL-DETAILS, BRANCH-CLOCK-CAUSE-EQ-VARIANT-MISMATCH, BRANCH-CLOCK-ERROR-EQ-DISPOSITION-MISMATCH, BRANCH-CLOCK-ERROR-DISPLAY-REFUSAL-DETAIL, BRANCH-CLOCK-ERROR-SOURCE-REFUSAL-NONE
/// // Contract: family-level refusal ClockError exposes refusal_detail, reports None for member_source/downcast/Error::source, compares refusal details structurally after disposition, and renders canonical identifier spellings.
/// // Arrange: ValueRefusal ReceiptFormRefusal on TimestampOutput, an identical ValueRefusal error, a PreEffectFailure error with the same refusal detail, and a ValueRefusal member-sourced error.
/// // Act: inspect refusal_detail, member_source, downcast_member_source, Error::source, Display output, and outer equality comparisons.
/// // Assert: refusal_detail matches TimestampOutput, member accessors and Error::source are None, matching refusal errors compare equal, disposition and cause mismatches compare unequal, and Display renders "value_refusal", "receipt_form_refusal", and "clock_timestamp".
/// use std::error::Error;
/// use clock_port::declaration::ClockDeclarationError;
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
///     ClockProductSlot, ClockRefusalDetail,
/// };
///
/// // Arrange
/// let refusal_error = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::ValueRefusal,
///     cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::TimestampOutput,
///     }),
/// });
/// let matching_refusal = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::ValueRefusal,
///     cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::TimestampOutput,
///     }),
/// });
/// let different_disposition = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::PreEffectFailure,
///     cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::TimestampOutput,
///     }),
/// });
/// let member_backed = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::ValueRefusal,
///     cause: ClockErrorCause::from_member_error(ClockDeclarationError::ZeroWallClockTimestamp),
/// });
///
/// // Act
/// let detail = refusal_error.refusal_detail();
/// let member = refusal_error.member_source();
/// let downcast = refusal_error.downcast_member_source::<ClockDeclarationError>();
/// let std_source = refusal_error.source();
/// let rendered = refusal_error.to_string();
///
/// // Assert
/// assert_eq!(
///     detail,
///     Some(&ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::TimestampOutput,
///     })
/// );
/// assert!(member.is_none());
/// assert!(downcast.is_none());
/// assert!(std_source.is_none());
/// assert_eq!(refusal_error, matching_refusal);
/// assert_ne!(refusal_error, different_disposition);
/// assert_ne!(refusal_error, member_backed);
/// assert!(rendered.contains("value_refusal"));
/// assert!(rendered.contains("receipt_form_refusal"));
/// assert!(rendered.contains("clock_timestamp"));
/// ```
#[derive(Debug)]
pub struct ClockError {
    pub(super) disposition: ClockDisposition,
    pub(super) cause: ClockErrorCause,
}
