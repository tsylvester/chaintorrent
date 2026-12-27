//! Reusable `test-support` `<Type>Overrides`, `build_<type>` parameter builders, and
//! [`PexDiscoveryError`] variant builders for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};

use super::interface::{
    PexCallDeadlineExceededErrorParams, PexDiscoveryError, PexInnerClockErrorParams,
    PexProtocolFramingErrorParams, PexProtocolRefusalReason, PexSocketFailureClass,
    PexSocketOperationKind, PexSocketTransportErrorParams, PexTargetRefusalReason,
    PexUnsupportedTargetErrorParams,
};

const DEFAULT_OBSERVED_BYTE_LENGTH: usize = 512_usize;
const DEFAULT_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Optional field overrides for [`build_pex_socket_transport_error_params`] and
/// [`build_pex_socket_transport_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PexSocketTransportErrorParamsOverrides {
    /// Optional replacement [`PexSocketOperationKind`] (defaults to [`PexSocketOperationKind::Connect`]).
    pub operation: Option<PexSocketOperationKind>,
    /// Optional replacement [`PexSocketFailureClass`] (defaults to [`PexSocketFailureClass::TimedOut`]).
    pub failure_class: Option<PexSocketFailureClass>,
}

/// Builds valid [`PexSocketTransportErrorParams`] defaulting to `Connect` and `TimedOut`.
#[must_use]
pub const fn build_pex_socket_transport_error_params(
    overrides: PexSocketTransportErrorParamsOverrides,
) -> PexSocketTransportErrorParams {
    PexSocketTransportErrorParams {
        operation: match overrides.operation {
            Some(operation) => operation,
            None => PexSocketOperationKind::Connect,
        },
        failure_class: match overrides.failure_class {
            Some(failure_class) => failure_class,
            None => PexSocketFailureClass::TimedOut,
        },
    }
}

/// Optional field overrides for [`build_pex_protocol_framing_error_params`] and
/// [`build_pex_protocol_framing_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PexProtocolFramingErrorParamsOverrides {
    /// Optional replacement [`PexProtocolRefusalReason`] (defaults to [`PexProtocolRefusalReason::MalformedBencode`]).
    pub reason: Option<PexProtocolRefusalReason>,
    /// Optional replacement `observed_byte_length` (defaults to `Some(512)`).
    pub observed_byte_length: Option<Option<usize>>,
}

/// Builds valid [`PexProtocolFramingErrorParams`] defaulting to `MalformedBencode` and `Some(512)`.
#[must_use]
pub const fn build_pex_protocol_framing_error_params(
    overrides: PexProtocolFramingErrorParamsOverrides,
) -> PexProtocolFramingErrorParams {
    PexProtocolFramingErrorParams {
        reason: match overrides.reason {
            Some(reason) => reason,
            None => PexProtocolRefusalReason::MalformedBencode,
        },
        observed_byte_length: match overrides.observed_byte_length {
            Some(observed_byte_length) => observed_byte_length,
            None => Some(DEFAULT_OBSERVED_BYTE_LENGTH),
        },
    }
}

/// Optional field overrides for [`build_pex_unsupported_target_error_params`] and
/// [`build_pex_unsupported_target_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PexUnsupportedTargetErrorParamsOverrides {
    /// Optional replacement [`PexTargetRefusalReason`] (defaults to [`PexTargetRefusalReason::UnsupportedLocatorKind`]).
    pub reason: Option<PexTargetRefusalReason>,
}

/// Builds valid [`PexUnsupportedTargetErrorParams`] defaulting to `UnsupportedLocatorKind`.
#[must_use]
pub const fn build_pex_unsupported_target_error_params(
    overrides: PexUnsupportedTargetErrorParamsOverrides,
) -> PexUnsupportedTargetErrorParams {
    PexUnsupportedTargetErrorParams {
        reason: match overrides.reason {
            Some(reason) => reason,
            None => PexTargetRefusalReason::UnsupportedLocatorKind,
        },
    }
}

/// Optional field overrides for [`build_pex_call_deadline_exceeded_error_params`] and
/// [`build_pex_call_deadline_exceeded_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PexCallDeadlineExceededErrorParamsOverrides {
    /// Optional replacement `deadline_millis` (defaults to `5_000`).
    pub deadline_millis: Option<u64>,
}

/// Builds valid [`PexCallDeadlineExceededErrorParams`] defaulting to `5_000` ms.
#[must_use]
pub const fn build_pex_call_deadline_exceeded_error_params(
    overrides: PexCallDeadlineExceededErrorParamsOverrides,
) -> PexCallDeadlineExceededErrorParams {
    PexCallDeadlineExceededErrorParams {
        deadline_millis: match overrides.deadline_millis {
            Some(deadline_millis) => deadline_millis,
            None => DEFAULT_DEADLINE_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_pex_inner_clock_error_params`] and
/// [`build_pex_inner_clock_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PexInnerClockErrorParamsOverrides {
    /// Optional replacement [`ClockOperationKind`] (defaults to [`ClockOperationKind::RetryBackoffWait`]).
    pub operation: Option<ClockOperationKind>,
    /// Optional replacement [`ClockError`] (defaults via [`build_clock_error`]).
    pub source: Option<ClockError>,
}

/// Builds valid [`PexInnerClockErrorParams`] defaulting `operation` to
/// [`ClockOperationKind::RetryBackoffWait`] and `source` via [`build_clock_error`].
#[must_use]
pub fn build_pex_inner_clock_error_params(
    overrides: PexInnerClockErrorParamsOverrides,
) -> PexInnerClockErrorParams {
    PexInnerClockErrorParams {
        operation: overrides
            .operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
    }
}

/// Builds a `SocketTransport` [`PexDiscoveryError`] via [`PexDiscoveryError::socket_transport`].
#[must_use]
pub fn build_pex_socket_transport_error(
    overrides: PexSocketTransportErrorParamsOverrides,
) -> PexDiscoveryError {
    PexDiscoveryError::socket_transport(build_pex_socket_transport_error_params(overrides))
}

/// Builds a `ProtocolFraming` [`PexDiscoveryError`] via [`PexDiscoveryError::protocol_framing`].
#[must_use]
pub fn build_pex_protocol_framing_error(
    overrides: PexProtocolFramingErrorParamsOverrides,
) -> PexDiscoveryError {
    PexDiscoveryError::protocol_framing(build_pex_protocol_framing_error_params(overrides))
}

/// Builds an `UnsupportedTarget` [`PexDiscoveryError`] via [`PexDiscoveryError::unsupported_target`].
#[must_use]
pub fn build_pex_unsupported_target_error(
    overrides: PexUnsupportedTargetErrorParamsOverrides,
) -> PexDiscoveryError {
    PexDiscoveryError::unsupported_target(build_pex_unsupported_target_error_params(overrides))
}

/// Builds a `CallDeadlineExceeded` [`PexDiscoveryError`] via
/// [`PexDiscoveryError::call_deadline_exceeded`].
#[must_use]
pub fn build_pex_call_deadline_exceeded_error(
    overrides: PexCallDeadlineExceededErrorParamsOverrides,
) -> PexDiscoveryError {
    PexDiscoveryError::call_deadline_exceeded(build_pex_call_deadline_exceeded_error_params(
        overrides,
    ))
}

/// Builds an `InnerClock` [`PexDiscoveryError`] via [`PexDiscoveryError::inner_clock`].
#[must_use]
pub fn build_pex_inner_clock_error(
    overrides: PexInnerClockErrorParamsOverrides,
) -> PexDiscoveryError {
    PexDiscoveryError::inner_clock(build_pex_inner_clock_error_params(overrides))
}

/// Builds a default [`PexDiscoveryError`] (`SocketTransport` with default parameters) for adapter
/// and contract tests.
#[must_use]
pub fn build_pex_discovery_error() -> PexDiscoveryError {
    build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default())
}
