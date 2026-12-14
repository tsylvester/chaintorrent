//! Reusable `test-support` builders and synthetic member-source fixture for [`super`].

use std::error::Error;
use std::fmt;

use crate::declaration::ClockOperationKind;

use super::interface::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};

const DEFAULT_SYNTHETIC_OPERATION: ClockOperationKind = ClockOperationKind::WallClockSample;
const DEFAULT_SYNTHETIC_DIAGNOSTIC_CODE: u32 = 1001_u32;

/// Optional field overrides for [`build_clock_error_constructor_params`] and [`build_clock_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClockErrorConstructorParamsOverrides {
    /// Optional replacement [`ClockDisposition`].
    pub disposition: Option<ClockDisposition>,
    /// Optional replacement [`ClockErrorCause`].
    pub cause: Option<ClockErrorCause>,
}

/// Builds a valid [`ClockErrorConstructorParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_clock_error_constructor_params(
    overrides: ClockErrorConstructorParamsOverrides,
) -> ClockErrorConstructorParams {
    ClockErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ClockDisposition::ValueRefusal),
        cause: overrides.cause.unwrap_or(ClockErrorCause::RefusalDetail(
            ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            },
        )),
    }
}

/// Builds a real [`ClockError`] instance via [`ClockError::new`] and [`build_clock_error_constructor_params`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-CLOCK-ERROR-NEW, BRANCH-CLOCK-ERROR-DOWNCAST-MATCH
/// // Contract: build_clock_error and build_synthetic_clock_member_error construct real thread-safe ClockError fixtures supporting outer equality and typed downcast assertions.
/// // Arrange: build_clock_error with PreEffectFailure and a SyntheticClockMemberError built with RetryBackoffWait and diagnostic_code 503.
/// // Act: compare against an independently built outer ClockError and downcast the opaque member source to SyntheticClockMemberError.
/// // Assert: outer ClockError values compare equal and downcast_member_source equals the expected SyntheticClockMemberError.
/// use clock_port::declaration::ClockOperationKind;
/// use clock_port::error::{
///     ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
///     SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
///     build_synthetic_clock_member_error,
/// };
///
/// // Arrange
/// let error = build_clock_error(ClockErrorConstructorParamsOverrides {
///     disposition: Some(ClockDisposition::PreEffectFailure),
///     cause: Some(ClockErrorCause::from_member_error(
///         build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
///             operation: Some(ClockOperationKind::RetryBackoffWait),
///             diagnostic_code: Some(503_u32),
///         }),
///     )),
/// });
/// let expected_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
///     disposition: Some(ClockDisposition::PreEffectFailure),
///     cause: Some(ClockErrorCause::from_member_error(
///         build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
///     )),
/// });
/// let expected_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
///     operation: Some(ClockOperationKind::RetryBackoffWait),
///     diagnostic_code: Some(503_u32),
/// });
///
/// // Act
/// let recovered = error.downcast_member_source::<SyntheticClockMemberError>();
///
/// // Assert
/// assert_eq!(error, expected_outer);
/// assert_eq!(recovered, Some(&expected_member));
/// ```
#[must_use]
pub fn build_clock_error(overrides: ClockErrorConstructorParamsOverrides) -> ClockError {
    ClockError::new(build_clock_error_constructor_params(overrides))
}

/// Thread-safe synthetic member-error fixture exercising opaque `MemberSource` equality and typed `downcast_member_source` assertions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyntheticClockMemberError {
    /// Clock operation kind associated with this synthetic failure.
    pub operation: ClockOperationKind,
    /// Deterministic non-secret diagnostic code distinguishing synthetic member error instances.
    pub diagnostic_code: u32,
}

impl fmt::Display for SyntheticClockMemberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "synthetic clock member error on {} (code {})",
            self.operation.name(),
            self.diagnostic_code
        )
    }
}

impl Error for SyntheticClockMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

/// Optional field overrides for [`build_synthetic_clock_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyntheticClockMemberErrorOverrides {
    /// Optional replacement [`ClockOperationKind`].
    pub operation: Option<ClockOperationKind>,
    /// Optional replacement `diagnostic_code`.
    pub diagnostic_code: Option<u32>,
}

/// Builds a valid [`SyntheticClockMemberError`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_synthetic_clock_member_error(
    overrides: SyntheticClockMemberErrorOverrides,
) -> SyntheticClockMemberError {
    SyntheticClockMemberError {
        operation: overrides.operation.unwrap_or(DEFAULT_SYNTHETIC_OPERATION),
        diagnostic_code: overrides
            .diagnostic_code
            .unwrap_or(DEFAULT_SYNTHETIC_DIAGNOSTIC_CODE),
    }
}
