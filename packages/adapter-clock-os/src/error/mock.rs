//! Reusable `test-support` builders and unit-test-only crate-internal OS diagnostic parameter builders for [`super`].

#[cfg(test)]
use std::io;
#[cfg(test)]
use std::time::SystemTimeError;

use clock_port::declaration::ClockOperationKind;

#[cfg(test)]
use super::interface::{OsClockDomain, OsClockIoErrorParams, OsClockSystemTimeErrorParams};
use super::interface::{OsClockError, OsClockErrorConstructorParams, OsClockErrorDetail};

/// Optional field overrides for [`build_os_clock_error_constructor_params`] and [`build_os_clock_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OsClockErrorConstructorParamsOverrides {
    /// Optional replacement [`OsClockErrorDetail`].
    pub detail: Option<OsClockErrorDetail>,
}

/// Builds a valid [`OsClockErrorConstructorParams`] instance defaulting to [`OsClockErrorDetail::WallClockBeforeUnixEpoch`] for [`ClockOperationKind::WallClockSample`].
#[must_use]
pub fn build_os_clock_error_constructor_params(
    overrides: OsClockErrorConstructorParamsOverrides,
) -> OsClockErrorConstructorParams {
    OsClockErrorConstructorParams {
        detail: overrides
            .detail
            .unwrap_or(OsClockErrorDetail::WallClockBeforeUnixEpoch {
                operation: ClockOperationKind::WallClockSample,
            }),
    }
}

/// Builds a real [`OsClockError`] instance via [`OsClockError::new`] and [`build_os_clock_error_constructor_params`].
#[must_use]
pub fn build_os_clock_error(overrides: OsClockErrorConstructorParamsOverrides) -> OsClockError {
    OsClockError::new(build_os_clock_error_constructor_params(overrides))
}

/// Unit-test-only field overrides for [`build_os_clock_system_time_error_params`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OsClockSystemTimeErrorParamsOverrides {
    /// Optional replacement [`ClockOperationKind`] (defaults to [`ClockOperationKind::WallClockSample`]).
    pub(crate) operation: Option<ClockOperationKind>,
}

/// Builds crate-internal [`OsClockSystemTimeErrorParams`] over a handed [`SystemTimeError`] reference.
#[cfg(test)]
#[must_use]
pub(crate) fn build_os_clock_system_time_error_params<'a>(
    source: &'a SystemTimeError,
    overrides: OsClockSystemTimeErrorParamsOverrides,
) -> OsClockSystemTimeErrorParams<'a> {
    OsClockSystemTimeErrorParams {
        operation: overrides
            .operation
            .unwrap_or(ClockOperationKind::WallClockSample),
        source,
    }
}

/// Unit-test-only field overrides for [`build_os_clock_io_error_params`].
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OsClockIoErrorParamsOverrides {
    /// Optional replacement [`OsClockDomain`] (defaults to [`OsClockDomain::RetryTimer`]).
    pub(crate) domain: Option<OsClockDomain>,
    /// Optional replacement [`ClockOperationKind`] (defaults to [`ClockOperationKind::RetryBackoffWait`]).
    pub(crate) operation: Option<ClockOperationKind>,
}

/// Builds crate-internal [`OsClockIoErrorParams`] over a handed [`io::Error`] reference.
#[cfg(test)]
#[must_use]
pub(crate) fn build_os_clock_io_error_params<'a>(
    source: &'a io::Error,
    overrides: OsClockIoErrorParamsOverrides,
) -> OsClockIoErrorParams<'a> {
    OsClockIoErrorParams {
        domain: overrides.domain.unwrap_or(OsClockDomain::RetryTimer),
        operation: overrides
            .operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        source,
    }
}
