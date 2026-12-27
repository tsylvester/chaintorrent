//! Reusable `test-support` builders and multi-hop clock-cause fixture for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_synthetic_clock_member_error,
};

use super::interface::{
    TrackerCallDeadlineErrorParams, TrackerDiscoveryError, TrackerInnerClockErrorParams,
    TrackerProtocolRefusalReason, TrackerProtocolResponseErrorParams, TrackerProtocolScheme,
    TrackerSocketStage, TrackerSocketTransportErrorParams, TrackerTargetRefusalErrorParams,
    TrackerTargetRefusalReason,
};

const DEFAULT_ENDPOINT_INDEX: usize = 0;
const DEFAULT_HTTP_STATUS_CODE: Option<u16> = Some(503_u16);
const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Optional field overrides for [`build_tracker_socket_transport_error_params`] and
/// [`build_tracker_socket_transport_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackerSocketTransportErrorParamsOverrides {
    /// Optional replacement [`TrackerProtocolScheme`].
    pub scheme: Option<TrackerProtocolScheme>,
    /// Optional replacement [`TrackerSocketStage`].
    pub stage: Option<TrackerSocketStage>,
    /// Optional replacement zero-based endpoint index.
    pub endpoint_index: Option<usize>,
}

/// Builds a valid [`TrackerSocketTransportErrorParams`] instance with documented defaults and field
/// overrides.
#[must_use]
pub const fn build_tracker_socket_transport_error_params(
    overrides: TrackerSocketTransportErrorParamsOverrides,
) -> TrackerSocketTransportErrorParams {
    TrackerSocketTransportErrorParams {
        scheme: match overrides.scheme {
            Some(value) => value,
            None => TrackerProtocolScheme::Http,
        },
        stage: match overrides.stage {
            Some(value) => value,
            None => TrackerSocketStage::Connect,
        },
        endpoint_index: match overrides.endpoint_index {
            Some(value) => value,
            None => DEFAULT_ENDPOINT_INDEX,
        },
    }
}

/// Optional field overrides for [`build_tracker_protocol_response_error_params`] and
/// [`build_tracker_protocol_response_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackerProtocolResponseErrorParamsOverrides {
    /// Optional replacement [`TrackerProtocolScheme`].
    pub scheme: Option<TrackerProtocolScheme>,
    /// Optional replacement [`TrackerProtocolRefusalReason`].
    pub reason: Option<TrackerProtocolRefusalReason>,
    /// Optional replacement zero-based endpoint index.
    pub endpoint_index: Option<usize>,
    /// Optional replacement optional HTTP status code (`Some(None)` clears the status code).
    pub status_code: Option<Option<u16>>,
}

/// Builds a valid [`TrackerProtocolResponseErrorParams`] instance with documented defaults and
/// field overrides.
#[must_use]
pub const fn build_tracker_protocol_response_error_params(
    overrides: TrackerProtocolResponseErrorParamsOverrides,
) -> TrackerProtocolResponseErrorParams {
    TrackerProtocolResponseErrorParams {
        scheme: match overrides.scheme {
            Some(value) => value,
            None => TrackerProtocolScheme::Http,
        },
        reason: match overrides.reason {
            Some(value) => value,
            None => TrackerProtocolRefusalReason::HttpStatusRejected,
        },
        endpoint_index: match overrides.endpoint_index {
            Some(value) => value,
            None => DEFAULT_ENDPOINT_INDEX,
        },
        status_code: match overrides.status_code {
            Some(value) => value,
            None => DEFAULT_HTTP_STATUS_CODE,
        },
    }
}

/// Optional field overrides for [`build_tracker_target_refusal_error_params`] and
/// [`build_tracker_target_refusal_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackerTargetRefusalErrorParamsOverrides {
    /// Optional replacement [`TrackerTargetRefusalReason`].
    pub reason: Option<TrackerTargetRefusalReason>,
}

/// Builds a valid [`TrackerTargetRefusalErrorParams`] instance with documented defaults and field
/// overrides.
#[must_use]
pub const fn build_tracker_target_refusal_error_params(
    overrides: TrackerTargetRefusalErrorParamsOverrides,
) -> TrackerTargetRefusalErrorParams {
    TrackerTargetRefusalErrorParams {
        reason: match overrides.reason {
            Some(value) => value,
            None => TrackerTargetRefusalReason::UnacceptedQueryForm,
        },
    }
}

/// Optional field overrides for [`build_tracker_call_deadline_error_params`] and
/// [`build_tracker_call_deadline_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrackerCallDeadlineErrorParamsOverrides {
    /// Optional replacement [`TrackerProtocolScheme`].
    pub scheme: Option<TrackerProtocolScheme>,
    /// Optional replacement zero-based endpoint index.
    pub endpoint_index: Option<usize>,
    /// Optional replacement elapsed deadline in milliseconds.
    pub deadline_millis: Option<u64>,
}

/// Builds a valid [`TrackerCallDeadlineErrorParams`] instance with documented defaults and field
/// overrides.
#[must_use]
pub const fn build_tracker_call_deadline_error_params(
    overrides: TrackerCallDeadlineErrorParamsOverrides,
) -> TrackerCallDeadlineErrorParams {
    TrackerCallDeadlineErrorParams {
        scheme: match overrides.scheme {
            Some(value) => value,
            None => TrackerProtocolScheme::Udp,
        },
        endpoint_index: match overrides.endpoint_index {
            Some(value) => value,
            None => DEFAULT_ENDPOINT_INDEX,
        },
        deadline_millis: match overrides.deadline_millis {
            Some(value) => value,
            None => DEFAULT_CALL_DEADLINE_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_tracker_inner_clock_error_params`] and
/// [`build_tracker_inner_clock_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TrackerInnerClockErrorParamsOverrides {
    /// Optional replacement [`ClockOperationKind`] (defaults to `RetryBackoffWait`).
    pub operation: Option<ClockOperationKind>,
    /// Optional replacement uniquely owned [`ClockError`] (defaults to [`build_clock_error`]).
    pub source: Option<ClockError>,
}

/// Builds a valid [`TrackerInnerClockErrorParams`] instance defaulting `operation` to
/// [`ClockOperationKind::RetryBackoffWait`] and `source` via [`build_clock_error`].
#[must_use]
pub fn build_tracker_inner_clock_error_params(
    overrides: TrackerInnerClockErrorParamsOverrides,
) -> TrackerInnerClockErrorParams {
    TrackerInnerClockErrorParams {
        operation: overrides
            .operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
    }
}

/// Builds a `SocketTransport` [`TrackerDiscoveryError`] via
/// [`TrackerDiscoveryError::socket_transport`].
#[must_use]
pub fn build_tracker_socket_transport_error(
    overrides: TrackerSocketTransportErrorParamsOverrides,
) -> TrackerDiscoveryError {
    TrackerDiscoveryError::socket_transport(build_tracker_socket_transport_error_params(overrides))
}

/// Builds a `ProtocolResponse` [`TrackerDiscoveryError`] via
/// [`TrackerDiscoveryError::protocol_response`].
#[must_use]
pub fn build_tracker_protocol_response_error(
    overrides: TrackerProtocolResponseErrorParamsOverrides,
) -> TrackerDiscoveryError {
    TrackerDiscoveryError::protocol_response(build_tracker_protocol_response_error_params(
        overrides,
    ))
}

/// Builds a `TargetRefusal` [`TrackerDiscoveryError`] via
/// [`TrackerDiscoveryError::target_refusal`].
#[must_use]
pub fn build_tracker_target_refusal_error(
    overrides: TrackerTargetRefusalErrorParamsOverrides,
) -> TrackerDiscoveryError {
    TrackerDiscoveryError::target_refusal(build_tracker_target_refusal_error_params(overrides))
}

/// Builds a `CallDeadlineExceeded` [`TrackerDiscoveryError`] via
/// [`TrackerDiscoveryError::call_deadline_exceeded`].
#[must_use]
pub fn build_tracker_call_deadline_error(
    overrides: TrackerCallDeadlineErrorParamsOverrides,
) -> TrackerDiscoveryError {
    TrackerDiscoveryError::call_deadline_exceeded(build_tracker_call_deadline_error_params(
        overrides,
    ))
}

/// Builds an `InnerClockFailure` [`TrackerDiscoveryError`] via
/// [`TrackerDiscoveryError::inner_clock_failure`].
#[must_use]
pub fn build_tracker_inner_clock_error(
    overrides: TrackerInnerClockErrorParamsOverrides,
) -> TrackerDiscoveryError {
    TrackerDiscoveryError::inner_clock_failure(build_tracker_inner_clock_error_params(overrides))
}

/// Builds a default [`TrackerDiscoveryError`] (`SocketTransport` variant) via
/// [`build_tracker_socket_transport_error`].
#[must_use]
pub fn build_tracker_discovery_error(
    overrides: TrackerSocketTransportErrorParamsOverrides,
) -> TrackerDiscoveryError {
    build_tracker_socket_transport_error(overrides)
}

/// Builds an `InnerClockFailure` [`TrackerDiscoveryError`] wrapping a
/// [`SyntheticClockMemberError`](clock_port::error::SyntheticClockMemberError)-backed
/// [`ClockError`] for multi-hop reference downcasting verification.
#[must_use]
pub fn build_tracker_inner_clock_member_error(
    overrides: SyntheticClockMemberErrorOverrides,
) -> TrackerDiscoveryError {
    let member_error = build_synthetic_clock_member_error(overrides);
    let clock_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(member_error)),
    });
    build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides {
        operation: Some(member_error.operation),
        source: Some(clock_error),
    })
}
