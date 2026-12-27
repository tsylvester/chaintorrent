//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`]
//! owned parameter structs and [`DhtDiscoveryError`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};

use crate::declaration::DhtDiscoveryDeclarationError;

use super::interface::{
    DhtBootstrapUnreachableErrorParams, DhtCallDeadlineExpiredErrorParams,
    DhtClockDependencyErrorParams, DhtDeclarationInvariantErrorParams, DhtDiscoveryError,
    DhtKrpcProtocolRefusalErrorParams, DhtKrpcRefusalReason, DhtRetryBudgetExhaustedErrorParams,
    DhtSocketErrorKind, DhtSocketPhase, DhtUdpSocketIoErrorParams,
};

const DEFAULT_KRPC_DATAGRAM_BYTE_LENGTH: usize = 128_usize;
const DEFAULT_ATTEMPTED_BOOTSTRAP_NODES: usize = 3_usize;
const DEFAULT_DEADLINE_MILLIS: u64 = 5_000_u64;
const DEFAULT_ATTEMPTS_COMPLETED: u8 = 2_u8;
const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3_u8;

/// Optional field overrides for [`build_dht_clock_dependency_error_params`] and
/// [`build_clock_dht_discovery_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DhtClockDependencyErrorParamsOverrides {
    /// Optional replacement [`ClockOperationKind`] (defaults to [`ClockOperationKind::RetryBackoffWait`]).
    pub operation: Option<ClockOperationKind>,
    /// Optional replacement [`ClockError`] (defaults via [`build_clock_error`]).
    pub source: Option<ClockError>,
}

/// Builds valid [`DhtClockDependencyErrorParams`] defaulting `operation` to
/// [`ClockOperationKind::RetryBackoffWait`] and `source` via [`build_clock_error`].
#[must_use]
pub fn build_dht_clock_dependency_error_params(
    overrides: DhtClockDependencyErrorParamsOverrides,
) -> DhtClockDependencyErrorParams {
    DhtClockDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_dht_declaration_invariant_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhtDeclarationInvariantErrorParamsOverrides {
    /// Optional replacement [`DhtDiscoveryDeclarationError`] (defaults to [`DhtDiscoveryDeclarationError::PlanExcludesDhtSource`]).
    pub source: Option<DhtDiscoveryDeclarationError>,
}

/// Builds valid [`DhtDeclarationInvariantErrorParams`] defaulting `source` to
/// [`DhtDiscoveryDeclarationError::PlanExcludesDhtSource`].
#[must_use]
pub fn build_dht_declaration_invariant_error_params(
    overrides: DhtDeclarationInvariantErrorParamsOverrides,
) -> DhtDeclarationInvariantErrorParams {
    DhtDeclarationInvariantErrorParams {
        source: overrides
            .source
            .unwrap_or(DhtDiscoveryDeclarationError::PlanExcludesDhtSource),
    }
}

/// Optional field overrides for [`build_dht_udp_socket_io_error_params`] and
/// [`build_udp_socket_io_dht_discovery_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhtUdpSocketIoErrorParamsOverrides {
    /// Optional replacement [`DhtSocketPhase`] (defaults to [`DhtSocketPhase::QuerySend`]).
    pub phase: Option<DhtSocketPhase>,
    /// Optional replacement [`DhtSocketErrorKind`] (defaults to [`DhtSocketErrorKind::TimedOut`]).
    pub io_kind: Option<DhtSocketErrorKind>,
    /// Optional replacement `raw_os_code` (defaults to `None`).
    pub raw_os_code: Option<Option<i32>>,
}

/// Builds valid [`DhtUdpSocketIoErrorParams`] defaulting to `QuerySend`, `TimedOut`, and `None`.
#[must_use]
pub fn build_dht_udp_socket_io_error_params(
    overrides: DhtUdpSocketIoErrorParamsOverrides,
) -> DhtUdpSocketIoErrorParams {
    DhtUdpSocketIoErrorParams {
        phase: overrides.phase.unwrap_or(DhtSocketPhase::QuerySend),
        io_kind: overrides.io_kind.unwrap_or(DhtSocketErrorKind::TimedOut),
        raw_os_code: overrides.raw_os_code.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_dht_krpc_protocol_refusal_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhtKrpcProtocolRefusalErrorParamsOverrides {
    /// Optional replacement [`DhtKrpcRefusalReason`] (defaults to [`DhtKrpcRefusalReason::MalformedBencode`]).
    pub reason: Option<DhtKrpcRefusalReason>,
    /// Optional replacement `datagram_byte_length` (defaults to `128`).
    pub datagram_byte_length: Option<usize>,
}

/// Builds valid [`DhtKrpcProtocolRefusalErrorParams`] defaulting to `MalformedBencode` and `128` bytes.
#[must_use]
pub fn build_dht_krpc_protocol_refusal_error_params(
    overrides: DhtKrpcProtocolRefusalErrorParamsOverrides,
) -> DhtKrpcProtocolRefusalErrorParams {
    DhtKrpcProtocolRefusalErrorParams {
        reason: overrides
            .reason
            .unwrap_or(DhtKrpcRefusalReason::MalformedBencode),
        datagram_byte_length: overrides
            .datagram_byte_length
            .unwrap_or(DEFAULT_KRPC_DATAGRAM_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_dht_bootstrap_unreachable_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhtBootstrapUnreachableErrorParamsOverrides {
    /// Optional replacement `attempted_bootstrap_nodes` (defaults to `3`).
    pub attempted_bootstrap_nodes: Option<usize>,
    /// Optional replacement `deadline_millis` (defaults to `5_000`).
    pub deadline_millis: Option<u64>,
}

/// Builds valid [`DhtBootstrapUnreachableErrorParams`] defaulting to `3` nodes and `5_000` ms.
#[must_use]
pub fn build_dht_bootstrap_unreachable_error_params(
    overrides: DhtBootstrapUnreachableErrorParamsOverrides,
) -> DhtBootstrapUnreachableErrorParams {
    DhtBootstrapUnreachableErrorParams {
        attempted_bootstrap_nodes: overrides
            .attempted_bootstrap_nodes
            .unwrap_or(DEFAULT_ATTEMPTED_BOOTSTRAP_NODES),
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
    }
}

/// Optional field overrides for [`build_dht_call_deadline_expired_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhtCallDeadlineExpiredErrorParamsOverrides {
    /// Optional replacement `deadline_millis` (defaults to `5_000`).
    pub deadline_millis: Option<u64>,
    /// Optional replacement `attempts_completed` (defaults to `2`).
    pub attempts_completed: Option<u8>,
}

/// Builds valid [`DhtCallDeadlineExpiredErrorParams`] defaulting to `5_000` ms and `2` attempts.
#[must_use]
pub fn build_dht_call_deadline_expired_error_params(
    overrides: DhtCallDeadlineExpiredErrorParamsOverrides,
) -> DhtCallDeadlineExpiredErrorParams {
    DhtCallDeadlineExpiredErrorParams {
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
        attempts_completed: overrides
            .attempts_completed
            .unwrap_or(DEFAULT_ATTEMPTS_COMPLETED),
    }
}

/// Optional field overrides for [`build_dht_retry_budget_exhausted_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhtRetryBudgetExhaustedErrorParamsOverrides {
    /// Optional replacement `max_retry_attempts` (defaults to `3`).
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement `deadline_millis` (defaults to `5_000`).
    pub deadline_millis: Option<u64>,
}

/// Builds valid [`DhtRetryBudgetExhaustedErrorParams`] defaulting to `3` attempts and `5_000` ms.
#[must_use]
pub fn build_dht_retry_budget_exhausted_error_params(
    overrides: DhtRetryBudgetExhaustedErrorParamsOverrides,
) -> DhtRetryBudgetExhaustedErrorParams {
    DhtRetryBudgetExhaustedErrorParams {
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS),
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
    }
}

/// Optional variant overrides for [`build_dht_discovery_error`].
///
/// When multiple fields are `Some`, the first populated variant in declaration order is selected;
/// when all fields are `None`, defaults to `CallDeadlineExpired` via
/// [`build_dht_call_deadline_expired_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DhtDiscoveryErrorOverrides {
    /// Optional `ClockDependency` variant parameters.
    pub clock_dependency: Option<DhtClockDependencyErrorParams>,
    /// Optional `DeclarationInvariant` variant parameters.
    pub declaration_invariant: Option<DhtDeclarationInvariantErrorParams>,
    /// Optional `UdpSocketIo` variant parameters.
    pub udp_socket_io: Option<DhtUdpSocketIoErrorParams>,
    /// Optional `KrpcProtocolRefusal` variant parameters.
    pub krpc_protocol_refusal: Option<DhtKrpcProtocolRefusalErrorParams>,
    /// Optional `BootstrapUnreachable` variant parameters.
    pub bootstrap_unreachable: Option<DhtBootstrapUnreachableErrorParams>,
    /// Optional `CallDeadlineExpired` variant parameters.
    pub call_deadline_expired: Option<DhtCallDeadlineExpiredErrorParams>,
    /// Optional `RetryBudgetExhausted` variant parameters.
    pub retry_budget_exhausted: Option<DhtRetryBudgetExhaustedErrorParams>,
}

/// Builds a valid [`DhtDiscoveryError`] via its production constructors.
#[must_use]
pub fn build_dht_discovery_error(overrides: DhtDiscoveryErrorOverrides) -> DhtDiscoveryError {
    if let Some(params) = overrides.clock_dependency {
        return DhtDiscoveryError::from_clock_error(params);
    }
    if let Some(params) = overrides.declaration_invariant {
        return DhtDiscoveryError::from_declaration_error(params);
    }
    if let Some(params) = overrides.udp_socket_io {
        return DhtDiscoveryError::from_udp_socket_io(params);
    }
    if let Some(params) = overrides.krpc_protocol_refusal {
        return DhtDiscoveryError::from_krpc_protocol_refusal(params);
    }
    if let Some(params) = overrides.bootstrap_unreachable {
        return DhtDiscoveryError::from_bootstrap_unreachable(params);
    }
    if let Some(params) = overrides.call_deadline_expired {
        return DhtDiscoveryError::from_call_deadline_expired(params);
    }
    if let Some(params) = overrides.retry_budget_exhausted {
        return DhtDiscoveryError::from_retry_budget_exhausted(params);
    }
    DhtDiscoveryError::from_call_deadline_expired(build_dht_call_deadline_expired_error_params(
        DhtCallDeadlineExpiredErrorParamsOverrides::default(),
    ))
}

/// Convenience builder constructing a `ClockDependency` [`DhtDiscoveryError`] via
/// [`DhtDiscoveryError::from_clock_error`] and [`build_dht_clock_dependency_error_params`].
#[must_use]
pub fn build_clock_dht_discovery_error(
    overrides: DhtClockDependencyErrorParamsOverrides,
) -> DhtDiscoveryError {
    DhtDiscoveryError::from_clock_error(build_dht_clock_dependency_error_params(overrides))
}

/// Convenience builder constructing a `UdpSocketIo` [`DhtDiscoveryError`] via
/// [`DhtDiscoveryError::from_udp_socket_io`] and [`build_dht_udp_socket_io_error_params`].
#[must_use]
pub fn build_udp_socket_io_dht_discovery_error(
    overrides: DhtUdpSocketIoErrorParamsOverrides,
) -> DhtDiscoveryError {
    DhtDiscoveryError::from_udp_socket_io(build_dht_udp_socket_io_error_params(overrides))
}
