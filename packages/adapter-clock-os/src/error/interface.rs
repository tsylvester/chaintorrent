//! Public closed-set identifiers, failure detail, constructor parameters, uniquely owned [`OsClockError`], and crate-internal OS syscall confinement types for [`super`].

use std::io;
use std::time::SystemTimeError;

use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockOperationKind, ClockRequestForm,
};

/// Closed operating-system clock domain separating calendar wall-clock reads, monotonic reads, and `XA-10` retry timers without leaking platform constants or runtime types.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-OS-CLOCK-DOMAIN-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: OsClockDomain::ALL is strictly ascending under Ord and OsClockDomain::name renders each closed domain's canonical snake-case spelling.
/// // Arrange: OsClockDomain::ALL in declared order and reversed order.
/// // Act: render spellings via name() and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["wall", "monotonic", "retry_timer"] and collecting reversed ALL reproduces OsClockDomain::ALL.
/// use std::collections::BTreeSet;
/// use adapter_clock_os::error::OsClockDomain;
///
/// // Arrange
/// let all = OsClockDomain::ALL;
/// let reversed = [all[2], all[1], all[0]];
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(OsClockDomain::name).collect();
/// let ordered: Vec<OsClockDomain> = reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(spellings, vec!["wall", "monotonic", "retry_timer"]);
/// assert_eq!(ordered, all.to_vec());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsClockDomain {
    /// Calendar wall-clock timestamp domain (`"wall"`).
    Wall,
    /// Monotonic elapsed-tick domain (`"monotonic"`).
    Monotonic,
    /// Cancel-safe `XA-10` retry-backoff timer domain (`"retry_timer"`).
    RetryTimer,
}

/// Closed failure classification for `adapter-clock-os` partitioning post-admission refusals from pre-effect operational and OS faults.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-OS-CLOCK-FAILURE-KIND-SPELLING, BRANCH-OS-CLOCK-FAILURE-KIND-VALUE-REFUSAL, BRANCH-OS-CLOCK-FAILURE-KIND-PRE-EFFECT, BRANCH-CLOSED-SET-ORDER
/// // Contract: OsClockFailureKind maps every closed variant to its canonical spelling and total ClockDisposition (ValueRefusal or PreEffectFailure) in strictly ascending Ord order.
/// // Arrange: OsClockFailureKind::AuthorityScopeExceeded, OsClockFailureKind::CallDeadlineExceeded, and OsClockFailureKind::ALL.
/// // Act: inspect name(), disposition(), and BTreeSet reconstruction from reversed ALL.
/// // Assert: AuthorityScopeExceeded maps to "authority_scope_exceeded"/ValueRefusal, CallDeadlineExceeded maps to "call_deadline_exceeded"/PreEffectFailure, and reversed ALL reconstructs ALL.
/// use std::collections::BTreeSet;
/// use adapter_clock_os::error::OsClockFailureKind;
/// use clock_port::error::ClockDisposition;
///
/// // Arrange
/// let refusal = OsClockFailureKind::AuthorityScopeExceeded;
/// let deadline = OsClockFailureKind::CallDeadlineExceeded;
/// let all = OsClockFailureKind::ALL;
///
/// // Act
/// let refusal_name = refusal.name();
/// let refusal_disposition = refusal.disposition();
/// let deadline_name = deadline.name();
/// let deadline_disposition = deadline.disposition();
/// let ordered: Vec<OsClockFailureKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(refusal_name, "authority_scope_exceeded");
/// assert_eq!(refusal_disposition, ClockDisposition::ValueRefusal);
/// assert_eq!(deadline_name, "call_deadline_exceeded");
/// assert_eq!(deadline_disposition, ClockDisposition::PreEffectFailure);
/// assert_eq!(ordered, all.to_vec());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsClockFailureKind {
    /// Requested operation exceeded the holder's admitted [`ClockAuthorityScope`] (`"authority_scope_exceeded"`).
    AuthorityScopeExceeded,
    /// Received [`ClockRequestForm`] is absent from the adapter's static declaration (`"unaccepted_request_form"`).
    UnacceptedRequestForm,
    /// Upstream [`clock_port::declaration`] codec or validation refused the invocation or reading (`"clock_declaration"`).
    ClockDeclaration,
    /// Admitted operational call deadline elapsed before completion (`"call_deadline_exceeded"`).
    CallDeadlineExceeded,
    /// Cancel-safe `IClockPort` invocation was cancelled before completion (`"operation_cancelled"`).
    OperationCancelled,
    /// OS wall-clock query returned a timestamp before the Unix epoch floor (`"wall_clock_before_unix_epoch"`).
    WallClockBeforeUnixEpoch,
    /// OS wall-clock or monotonic reading exceeded representable millisecond bounds (`"reading_out_of_range"`).
    ReadingOutOfRange,
    /// OS clock query or async timer subsystem failed with a confined platform error (`"timer_unavailable"`).
    TimerUnavailable,
}

/// Closed, heap-free, secret-free failure detail carried by [`OsClockError`] with zero OS or runtime error type leakage.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-DETAIL-KIND
/// // Contract: OsClockErrorDetail::kind classifies every detail variant into its corresponding OsClockFailureKind.
/// // Arrange: AuthorityScopeExceeded and ReadingOutOfRange details.
/// // Act: invoke OsClockErrorDetail::kind on both details.
/// // Assert: details classify as OsClockFailureKind::AuthorityScopeExceeded and OsClockFailureKind::ReadingOutOfRange.
/// use adapter_clock_os::error::{OsClockDomain, OsClockErrorDetail, OsClockFailureKind};
/// use clock_port::declaration::{ClockAuthorityScope, ClockOperationKind};
///
/// // Arrange
/// let scope_detail = OsClockErrorDetail::AuthorityScopeExceeded {
///     granted_scope: ClockAuthorityScope::WallClockReadOnly,
///     requested_operation: ClockOperationKind::RetryBackoffWait,
/// };
/// let range_detail = OsClockErrorDetail::ReadingOutOfRange {
///     domain: OsClockDomain::Monotonic,
///     operation: ClockOperationKind::MonotonicSample,
/// };
///
/// // Act
/// let scope_kind = scope_detail.kind();
/// let range_kind = range_detail.kind();
///
/// // Assert
/// assert_eq!(scope_kind, OsClockFailureKind::AuthorityScopeExceeded);
/// assert_eq!(range_kind, OsClockFailureKind::ReadingOutOfRange);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsClockErrorDetail {
    /// Adapter invocation requested an operation not permitted by the holder's admitted [`ClockAuthorityScope`].
    AuthorityScopeExceeded {
        /// Holder's admitted [`ClockAuthorityScope`].
        granted_scope: ClockAuthorityScope,
        /// Unpermitted [`ClockOperationKind`] requested by the invocation.
        requested_operation: ClockOperationKind,
    },
    /// Received [`ClockRequestForm`] is absent from the adapter's static declaration.
    UnacceptedRequestForm {
        /// Rejected [`ClockRequestForm`] not present in `accepted_request_forms`.
        rejected_form: ClockRequestForm,
    },
    /// Upstream [`ClockDeclarationError`] from receipt decode, `XA-06` freshness evaluation, `XA-10` backoff computation, or timestamp encoding.
    ClockDeclaration(ClockDeclarationError),
    /// Admitted operational call deadline elapsed before `operation` completed.
    CallDeadlineExceeded {
        /// [`ClockOperationKind`] whose call deadline expired.
        operation: ClockOperationKind,
        /// Elapsed call-deadline budget in milliseconds.
        deadline_millis: u64,
    },
    /// Cancel-safe `IClockPort` invocation was cancelled before completion with zero side effects.
    OperationCancelled {
        /// Cancelled [`ClockOperationKind`].
        operation: ClockOperationKind,
    },
    /// OS wall-clock query returned a time preceding the Unix epoch or below `OS_CLOCK_MIN_WALL_CLOCK_UNIX_MILLIS`.
    WallClockBeforeUnixEpoch {
        /// [`ClockOperationKind`] that observed a pre-epoch wall-clock reading.
        operation: ClockOperationKind,
    },
    /// OS wall-clock or monotonic reading exceeded `OS_CLOCK_MAX_REPRESENTABLE_MILLIS` or overflowed checked millisecond conversion.
    ReadingOutOfRange {
        /// [`OsClockDomain`] whose reading exceeded representable bounds.
        domain: OsClockDomain,
        /// [`ClockOperationKind`] whose reading exceeded representable bounds.
        operation: ClockOperationKind,
    },
    /// OS clock query or async timer subsystem failed with a confined OS or runtime error.
    TimerUnavailable {
        /// [`OsClockDomain`] whose clock or timer subsystem failed.
        domain: OsClockDomain,
        /// [`ClockOperationKind`] whose clock or timer subsystem failed.
        operation: ClockOperationKind,
    },
}

/// Crate-internal confined OS syscall diagnostic omitted from the public error surface, `PartialEq`, `Debug`, and `Display`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OsClockSyscallDiagnostic {
    /// Saturating millisecond underflow delta captured from [`SystemTimeError::duration`].
    SystemTimeUnderflow {
        /// Milliseconds before `UNIX_EPOCH`, saturated to `u64::MAX`.
        underflow_millis: u64,
    },
    /// Raw platform error number captured from [`io::Error::raw_os_error`].
    OsIo {
        /// Optional platform errno returned by `std::io::Error::raw_os_error`.
        raw_os_error: Option<i32>,
    },
}

/// Crate-internal constructor parameters confining a borrowed [`SystemTimeError`] inside [`OsClockError`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct OsClockSystemTimeErrorParams<'a> {
    /// [`ClockOperationKind`] that observed the pre-epoch wall-clock reading.
    pub(crate) operation: ClockOperationKind,
    /// Borrowed stdlib [`SystemTimeError`] whose underflow duration is confined without leaking the stdlib type.
    pub(crate) source: &'a SystemTimeError,
}

/// Crate-internal constructor parameters confining a borrowed [`io::Error`] inside [`OsClockError`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct OsClockIoErrorParams<'a> {
    /// [`OsClockDomain`] whose OS clock or timer subsystem failed.
    pub(crate) domain: OsClockDomain,
    /// [`ClockOperationKind`] that encountered the OS clock or timer fault.
    pub(crate) operation: ClockOperationKind,
    /// Borrowed stdlib [`io::Error`] whose optional raw errno is confined without leaking the stdlib type.
    pub(crate) source: &'a io::Error,
}

/// Public constructor parameters consumed by [`OsClockError::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsClockErrorConstructorParams {
    /// Closed public failure detail describing the `adapter-clock-os` refusal or pre-effect fault.
    pub detail: OsClockErrorDetail,
}

/// Uniquely owned, heap-free, secret-free, thread-safe `adapter-clock-os` member error confining OS clock, timer, and call-deadline failures.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-NEW, BRANCH-OS-CLOCK-ERROR-MEMBER-IDENTIFIER, BRANCH-OS-CLOCK-ERROR-INSPECT-DETAIL, BRANCH-OS-CLOCK-ERROR-INSPECT-KIND, BRANCH-OS-CLOCK-ERROR-INSPECT-DISPOSITION, BRANCH-OS-CLOCK-ERROR-OPERATION-SOME, BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR, BRANCH-CLOCK-ERROR-FROM-OS-CLOCK-ERROR, BRANCH-OS-CLOCK-ERROR-EQ, BRANCH-OS-CLOCK-ERROR-DEBUG, BRANCH-OS-CLOCK-ERROR-DISPLAY, BRANCH-OS-CLOCK-ERROR-SOURCE-NONE
/// // Contract: OsClockError::new constructs a Copy Send+Sync member error with read-only accessors, confined Debug/Display, None Error::source on local faults, and lossless conversion into ClockError via into_clock_error and From<OsClockError>.
/// // Arrange: CallDeadlineExceeded detail for RetryBackoffWait with deadline_millis = 5_000.
/// // Act: construct OsClockError, inspect accessors, Debug/Display/Error::source, and convert into ClockError via both into_clock_error and ClockError::from.
/// // Assert: error equals second, identifier is OsClock, detail/kind/disposition match CallDeadlineExceeded/PreEffectFailure, operation is Some(RetryBackoffWait), Error::source is None, Debug names OsClockError and omits syscall_diagnostic, Display renders os_clock/pre_effect_failure/call_deadline_exceeded/retry_backoff_wait/5000 and omits syscall_diagnostic, and both ClockError conversions match with PreEffectFailure, None refusal_detail, and intact downcast_member_source::<OsClockError> recovery.
/// use std::error::Error;
/// use adapter_clock_os::error::{
///     OsClockError, OsClockErrorConstructorParams, OsClockErrorDetail, OsClockFailureKind,
/// };
/// use clock_port::declaration::{ClockIdentifier, ClockOperationKind};
/// use clock_port::error::{ClockDisposition, ClockError};
///
/// // Arrange
/// let detail = OsClockErrorDetail::CallDeadlineExceeded {
///     operation: ClockOperationKind::RetryBackoffWait,
///     deadline_millis: 5_000_u64,
/// };
///
/// // Act
/// let error = OsClockError::new(OsClockErrorConstructorParams { detail });
/// let second = OsClockError::new(OsClockErrorConstructorParams { detail });
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let clock_via_method = error.into_clock_error();
/// let clock_via_from = ClockError::from(second);
///
/// // Assert
/// assert_eq!(error, second);
/// assert_eq!(error.member_identifier(), ClockIdentifier::OsClock);
/// assert_eq!(error.detail(), detail);
/// assert_eq!(error.kind(), OsClockFailureKind::CallDeadlineExceeded);
/// assert_eq!(error.disposition(), ClockDisposition::PreEffectFailure);
/// assert_eq!(error.operation(), Some(ClockOperationKind::RetryBackoffWait));
/// assert!(error.source().is_none());
/// assert!(debug_text.contains("OsClockError"));
/// assert!(!debug_text.contains("syscall_diagnostic"));
/// assert!(display_text.contains("os_clock"));
/// assert!(display_text.contains("pre_effect_failure"));
/// assert!(display_text.contains("call_deadline_exceeded"));
/// assert!(display_text.contains("retry_backoff_wait"));
/// assert!(display_text.contains("5000"));
/// assert!(!display_text.contains("syscall_diagnostic"));
/// assert_eq!(clock_via_method, clock_via_from);
/// assert_eq!(clock_via_method.disposition(), ClockDisposition::PreEffectFailure);
/// assert_eq!(clock_via_method.refusal_detail(), None);
/// assert_eq!(clock_via_method.downcast_member_source::<OsClockError>(), Some(&error));
/// assert_eq!(clock_via_from.downcast_member_source::<OsClockError>(), Some(&second));
/// ```
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ERROR-FROM-CLOCK-DECLARATION, BRANCH-OS-CLOCK-ERROR-OPERATION-NONE, BRANCH-OS-CLOCK-ERROR-SOURCE-CLOCK-DECLARATION, BRANCH-OS-CLOCK-ERROR-DISPLAY, BRANCH-OS-CLOCK-ERROR-INTO-CLOCK-ERROR
/// // Contract: From<ClockDeclarationError> wraps upstream declaration errors as ValueRefusal with operation() == None and Error::source() exposing the carried ClockDeclarationError unchanged.
/// // Arrange: ClockDeclarationError::ZeroWallClockTimestamp.
/// // Act: convert into OsClockError via From, inspect accessors, Error::source, Display, and convert into ClockError.
/// // Assert: detail wraps upstream, kind is ClockDeclaration, disposition is ValueRefusal, operation is None, Error::source downcasts to ZeroWallClockTimestamp, Display renders os_clock/value_refusal/clock_declaration, and ClockError preserves ValueRefusal and recovers OsClockError unchanged.
/// use std::error::Error;
/// use adapter_clock_os::error::{OsClockError, OsClockErrorDetail, OsClockFailureKind};
/// use clock_port::declaration::ClockDeclarationError;
/// use clock_port::error::ClockDisposition;
///
/// // Arrange
/// let upstream = ClockDeclarationError::ZeroWallClockTimestamp;
///
/// // Act
/// let error = OsClockError::from(upstream);
/// let recovered_source = error
///     .source()
///     .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
///     .copied();
/// let display_text = format!("{error}");
/// let family_error = error.into_clock_error();
///
/// // Assert
/// assert_eq!(error.detail(), OsClockErrorDetail::ClockDeclaration(upstream));
/// assert_eq!(error.kind(), OsClockFailureKind::ClockDeclaration);
/// assert_eq!(error.disposition(), ClockDisposition::ValueRefusal);
/// assert_eq!(error.operation(), None);
/// assert_eq!(recovered_source, Some(upstream));
/// assert!(display_text.contains("os_clock"));
/// assert!(display_text.contains("value_refusal"));
/// assert!(display_text.contains("clock_declaration"));
/// assert_eq!(family_error.disposition(), ClockDisposition::ValueRefusal);
/// assert_eq!(family_error.downcast_member_source::<OsClockError>(), Some(&error));
/// ```
#[derive(Clone, Copy)]
pub struct OsClockError {
    pub(super) detail: OsClockErrorDetail,
    pub(super) syscall_diagnostic: Option<OsClockSyscallDiagnostic>,
}
