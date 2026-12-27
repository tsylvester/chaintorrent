//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`super`] owned
//! parameter structs and [`LocalDiscoveryError`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};

use crate::declaration::LocalDiscoveryDeclarationError;

use super::interface::{
    CallDeadlineExpiredErrorParams, ClockDependencyErrorParams, DeclarationInvariantErrorParams,
    LocalDiscoveryError, LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase,
    MalformedPeerDatagramErrorParams, RetryBudgetExhaustedErrorParams, SocketIoErrorParams,
};

const DEFAULT_DEADLINE_MILLIS: u64 = 5_000_u64;
const DEFAULT_ATTEMPTS_COMPLETED: u8 = 2_u8;
const DEFAULT_DATAGRAM_BYTE_LENGTH: usize = 128_usize;
const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 3_u8;

/// Optional field overrides for [`build_clock_dependency_error_params`] and [`build_clock_local_discovery_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClockDependencyErrorParamsOverrides {
    /// Optional override for [`ClockDependencyErrorParams::operation`].
    pub operation: Option<ClockOperationKind>,
    /// Optional override for [`ClockDependencyErrorParams::source`].
    pub source: Option<ClockError>,
}

/// Builds valid [`ClockDependencyErrorParams`] defaulting `operation` to
/// [`ClockOperationKind::RetryBackoffWait`] and `source` via [`build_clock_error`].
#[must_use]
pub fn build_clock_dependency_error_params(
    overrides: ClockDependencyErrorParamsOverrides,
) -> ClockDependencyErrorParams {
    ClockDependencyErrorParams {
        operation: overrides
            .operation
            .unwrap_or(ClockOperationKind::RetryBackoffWait),
        source: overrides
            .source
            .unwrap_or_else(|| build_clock_error(ClockErrorConstructorParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_declaration_invariant_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclarationInvariantErrorParamsOverrides {
    /// Optional override for [`DeclarationInvariantErrorParams::source`].
    pub source: Option<LocalDiscoveryDeclarationError>,
}

/// Builds valid [`DeclarationInvariantErrorParams`] defaulting `source` to
/// [`LocalDiscoveryDeclarationError::PlanExcludesLocalSource`].
#[must_use]
pub fn build_declaration_invariant_error_params(
    overrides: DeclarationInvariantErrorParamsOverrides,
) -> DeclarationInvariantErrorParams {
    DeclarationInvariantErrorParams {
        source: overrides
            .source
            .unwrap_or(LocalDiscoveryDeclarationError::PlanExcludesLocalSource),
    }
}

/// Optional field overrides for [`build_socket_io_error_params`] and [`build_socket_io_local_discovery_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketIoErrorParamsOverrides {
    /// Optional override for [`SocketIoErrorParams::phase`].
    pub phase: Option<LocalDiscoverySocketPhase>,
    /// Optional override for [`SocketIoErrorParams::io_kind`].
    pub io_kind: Option<LocalDiscoverySocketErrorKind>,
    /// Optional override for [`SocketIoErrorParams::raw_os_code`].
    pub raw_os_code: Option<Option<i32>>,
}

/// Builds valid [`SocketIoErrorParams`] defaulting to `Bind`, `NetworkUnreachable`, and `None`.
#[must_use]
pub fn build_socket_io_error_params(
    overrides: SocketIoErrorParamsOverrides,
) -> SocketIoErrorParams {
    SocketIoErrorParams {
        phase: overrides.phase.unwrap_or(LocalDiscoverySocketPhase::Bind),
        io_kind: overrides
            .io_kind
            .unwrap_or(LocalDiscoverySocketErrorKind::NetworkUnreachable),
        raw_os_code: overrides.raw_os_code.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_call_deadline_expired_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallDeadlineExpiredErrorParamsOverrides {
    /// Optional override for [`CallDeadlineExpiredErrorParams::deadline_millis`].
    pub deadline_millis: Option<u64>,
    /// Optional override for [`CallDeadlineExpiredErrorParams::attempts_completed`].
    pub attempts_completed: Option<u8>,
}

/// Builds valid [`CallDeadlineExpiredErrorParams`] defaulting to `5_000` ms and `2` attempts.
#[must_use]
pub fn build_call_deadline_expired_error_params(
    overrides: CallDeadlineExpiredErrorParamsOverrides,
) -> CallDeadlineExpiredErrorParams {
    CallDeadlineExpiredErrorParams {
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
        attempts_completed: overrides
            .attempts_completed
            .unwrap_or(DEFAULT_ATTEMPTS_COMPLETED),
    }
}

/// Optional field overrides for [`build_malformed_peer_datagram_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MalformedPeerDatagramErrorParamsOverrides {
    /// Optional override for [`MalformedPeerDatagramErrorParams::datagram_byte_length`].
    pub datagram_byte_length: Option<usize>,
}

/// Builds valid [`MalformedPeerDatagramErrorParams`] defaulting `datagram_byte_length` to `128`.
#[must_use]
pub fn build_malformed_peer_datagram_error_params(
    overrides: MalformedPeerDatagramErrorParamsOverrides,
) -> MalformedPeerDatagramErrorParams {
    MalformedPeerDatagramErrorParams {
        datagram_byte_length: overrides
            .datagram_byte_length
            .unwrap_or(DEFAULT_DATAGRAM_BYTE_LENGTH),
    }
}

/// Optional field overrides for [`build_retry_budget_exhausted_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBudgetExhaustedErrorParamsOverrides {
    /// Optional override for [`RetryBudgetExhaustedErrorParams::max_retry_attempts`].
    pub max_retry_attempts: Option<u8>,
    /// Optional override for [`RetryBudgetExhaustedErrorParams::deadline_millis`].
    pub deadline_millis: Option<u64>,
}

/// Builds valid [`RetryBudgetExhaustedErrorParams`] defaulting to `3` attempts and `5_000` ms.
#[must_use]
pub fn build_retry_budget_exhausted_error_params(
    overrides: RetryBudgetExhaustedErrorParamsOverrides,
) -> RetryBudgetExhaustedErrorParams {
    RetryBudgetExhaustedErrorParams {
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS),
        deadline_millis: overrides.deadline_millis.unwrap_or(DEFAULT_DEADLINE_MILLIS),
    }
}

/// Optional variant overrides for [`build_local_discovery_error`].
///
/// Defaults to [`LocalDiscoveryError::from_socket_io`] when all variant overrides are `None`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LocalDiscoveryErrorOverrides {
    /// Optional override constructing a `ClockDependency` error.
    pub clock_dependency: Option<ClockDependencyErrorParams>,
    /// Optional override constructing a `DeclarationInvariant` error.
    pub declaration_invariant: Option<DeclarationInvariantErrorParams>,
    /// Optional override constructing a `SocketIo` error.
    pub socket_io: Option<SocketIoErrorParams>,
    /// Optional override constructing a `CallDeadlineExpired` error.
    pub call_deadline_expired: Option<CallDeadlineExpiredErrorParams>,
    /// Optional override constructing a `MalformedPeerDatagram` error.
    pub malformed_peer_datagram: Option<MalformedPeerDatagramErrorParams>,
    /// Optional override constructing a `RetryBudgetExhausted` error.
    pub retry_budget_exhausted: Option<RetryBudgetExhaustedErrorParams>,
}

/// Builds a valid [`LocalDiscoveryError`], selecting the first supplied variant override or
/// defaulting to [`build_socket_io_local_discovery_error`].
#[must_use]
pub fn build_local_discovery_error(overrides: LocalDiscoveryErrorOverrides) -> LocalDiscoveryError {
    if let Some(params) = overrides.clock_dependency {
        LocalDiscoveryError::from_clock_error(params)
    } else if let Some(params) = overrides.declaration_invariant {
        LocalDiscoveryError::from_declaration_error(params)
    } else if let Some(params) = overrides.socket_io {
        LocalDiscoveryError::from_socket_io(params)
    } else if let Some(params) = overrides.call_deadline_expired {
        LocalDiscoveryError::from_call_deadline_expired(params)
    } else if let Some(params) = overrides.malformed_peer_datagram {
        LocalDiscoveryError::from_malformed_peer_datagram(params)
    } else if let Some(params) = overrides.retry_budget_exhausted {
        LocalDiscoveryError::from_retry_budget_exhausted(params)
    } else {
        build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides::default())
    }
}

/// Convenience builder constructing a `ClockDependency` [`LocalDiscoveryError`] via
/// [`LocalDiscoveryError::from_clock_error`] and [`build_clock_dependency_error_params`].
#[must_use]
pub fn build_clock_local_discovery_error(
    overrides: ClockDependencyErrorParamsOverrides,
) -> LocalDiscoveryError {
    LocalDiscoveryError::from_clock_error(build_clock_dependency_error_params(overrides))
}

/// Convenience builder constructing a `SocketIo` [`LocalDiscoveryError`] via
/// [`LocalDiscoveryError::from_socket_io`] and [`build_socket_io_error_params`].
#[must_use]
pub fn build_socket_io_local_discovery_error(
    overrides: SocketIoErrorParamsOverrides,
) -> LocalDiscoveryError {
    LocalDiscoveryError::from_socket_io(build_socket_io_error_params(overrides))
}
