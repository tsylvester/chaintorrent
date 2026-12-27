//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] constructor parameters, decomposed parts, and [`super::UnixSocketIpcError`].

use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use ipc_port::error::{
    IpcUnconsumedInputs, IpcUnconsumedInputsOverrides, build_ipc_unconsumed_inputs,
};

use crate::declaration::UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER;

use super::interface::{
    InnerEntropyErrorParams, UnixSocketIpcError, UnixSocketIpcErrorCause,
    UnixSocketIpcErrorConstructorParams, UnixSocketIpcErrorParts, UnixSocketOperation,
    UnixSocketOsFailureKind,
};

/// Optional field overrides for [`build_unix_socket_ipc_error_constructor_params`] and [`build_unix_socket_ipc_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnixSocketIpcErrorConstructorParamsOverrides {
    /// Optional replacement [`UnixSocketIpcErrorCause`].
    pub cause: Option<UnixSocketIpcErrorCause>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`UnixSocketIpcErrorConstructorParams`] defaulting to `OsTransport` (`SocketConnect` / `EndpointUnavailable`) with empty unconsumed inputs.
#[must_use]
pub fn build_unix_socket_ipc_error_constructor_params(
    overrides: UnixSocketIpcErrorConstructorParamsOverrides,
) -> UnixSocketIpcErrorConstructorParams {
    UnixSocketIpcErrorConstructorParams {
        cause: overrides
            .cause
            .unwrap_or(UnixSocketIpcErrorCause::OsTransport {
                operation: UnixSocketOperation::SocketConnect,
                failure_kind: UnixSocketOsFailureKind::EndpointUnavailable,
                deadline_millis: None,
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a [`UnixSocketIpcError`] via [`UnixSocketIpcError::new`] from [`build_unix_socket_ipc_error_constructor_params`].
#[must_use]
pub fn build_unix_socket_ipc_error(
    overrides: UnixSocketIpcErrorConstructorParamsOverrides,
) -> UnixSocketIpcError {
    UnixSocketIpcError::new(build_unix_socket_ipc_error_constructor_params(overrides))
}

/// Optional field overrides for [`build_inner_entropy_error_params`] and [`build_inner_entropy_unix_socket_ipc_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InnerEntropyErrorParamsOverrides {
    /// Optional replacement inner [`EntropyIdentifier`].
    pub inner_member_id: Option<EntropyIdentifier>,
    /// Optional replacement preserved [`EntropyError`].
    pub source: Option<EntropyError>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`InnerEntropyErrorParams`] defaulting to [`UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER`] and a `PreEffectFailure` [`EntropyError`].
#[must_use]
pub fn build_inner_entropy_error_params(
    overrides: InnerEntropyErrorParamsOverrides,
) -> InnerEntropyErrorParams {
    InnerEntropyErrorParams {
        inner_member_id: overrides
            .inner_member_id
            .unwrap_or(UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER),
        source: overrides.source.unwrap_or_else(|| {
            build_entropy_error(EntropyErrorConstructorParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
                ..Default::default()
            })
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a [`UnixSocketIpcError`] via [`UnixSocketIpcError::from_inner_entropy`] from [`build_inner_entropy_error_params`].
#[must_use]
pub fn build_inner_entropy_unix_socket_ipc_error(
    overrides: InnerEntropyErrorParamsOverrides,
) -> UnixSocketIpcError {
    UnixSocketIpcError::from_inner_entropy(build_inner_entropy_error_params(overrides))
}

/// Optional field overrides for [`build_unix_socket_ipc_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnixSocketIpcErrorPartsOverrides {
    /// Optional replacement [`UnixSocketIpcErrorCause`].
    pub cause: Option<UnixSocketIpcErrorCause>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`UnixSocketIpcErrorParts`] aligned with [`build_unix_socket_ipc_error_constructor_params`] defaults.
#[must_use]
pub fn build_unix_socket_ipc_error_parts(
    overrides: UnixSocketIpcErrorPartsOverrides,
) -> UnixSocketIpcErrorParts {
    UnixSocketIpcErrorParts {
        cause: overrides
            .cause
            .unwrap_or(UnixSocketIpcErrorCause::OsTransport {
                operation: UnixSocketOperation::SocketConnect,
                failure_kind: UnixSocketOsFailureKind::EndpointUnavailable,
                deadline_millis: None,
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}
