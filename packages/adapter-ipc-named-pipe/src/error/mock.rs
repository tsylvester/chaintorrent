//! Reusable `test-support` `Option`-override builders for [`super`] owned error structures and constructor parameters.

use entropy_port::error::EntropyError;
use ipc_port::error::{
    IpcUnconsumedInputs, IpcUnconsumedInputsOverrides, build_ipc_unconsumed_inputs,
};

use super::interface::{
    NamedPipeInnerEntropyErrorParams, NamedPipeIpcError, NamedPipeIpcErrorCause,
    NamedPipeIpcErrorConstructorParams, NamedPipeOperationKind, NamedPipeWin32IoErrorParams,
};

const DEFAULT_OPERATION: NamedPipeOperationKind = NamedPipeOperationKind::CreatePipeInstance;
const DEFAULT_WIN32_ERROR_CODE: Option<u32> = Some(5);

/// Optional field overrides for [`build_named_pipe_ipc_error_constructor_params`] and [`build_named_pipe_ipc_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NamedPipeIpcErrorConstructorParamsOverrides {
    /// Optional replacement [`NamedPipeIpcErrorCause`].
    pub cause: Option<NamedPipeIpcErrorCause>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`NamedPipeIpcErrorConstructorParams`] defaulting to `Win32PipeIo` on `CreatePipeInstance` with Win32 code `Some(5)` and empty unconsumed inputs.
#[must_use]
pub fn build_named_pipe_ipc_error_constructor_params(
    overrides: NamedPipeIpcErrorConstructorParamsOverrides,
) -> NamedPipeIpcErrorConstructorParams {
    NamedPipeIpcErrorConstructorParams {
        cause: overrides
            .cause
            .unwrap_or(NamedPipeIpcErrorCause::Win32PipeIo {
                operation: DEFAULT_OPERATION,
                win32_error_code: DEFAULT_WIN32_ERROR_CODE,
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a [`NamedPipeIpcError`] via [`NamedPipeIpcError::new`] from [`build_named_pipe_ipc_error_constructor_params`].
#[must_use]
pub fn build_named_pipe_ipc_error(
    overrides: NamedPipeIpcErrorConstructorParamsOverrides,
) -> NamedPipeIpcError {
    NamedPipeIpcError::new(build_named_pipe_ipc_error_constructor_params(overrides))
}

/// Optional field overrides for [`build_named_pipe_win32_io_error_params`] and [`build_named_pipe_win32_io_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NamedPipeWin32IoErrorParamsOverrides {
    /// Optional replacement [`NamedPipeOperationKind`].
    pub operation: Option<NamedPipeOperationKind>,
    /// Optional replacement `Option<u32>` raw Win32 status code.
    pub win32_error_code: Option<Option<u32>>,
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`NamedPipeWin32IoErrorParams`] defaulting to `CreatePipeInstance`, Win32 code `Some(5)`, and empty unconsumed inputs.
#[must_use]
pub fn build_named_pipe_win32_io_error_params(
    overrides: NamedPipeWin32IoErrorParamsOverrides,
) -> NamedPipeWin32IoErrorParams {
    NamedPipeWin32IoErrorParams {
        operation: overrides.operation.unwrap_or(DEFAULT_OPERATION),
        win32_error_code: overrides
            .win32_error_code
            .unwrap_or(DEFAULT_WIN32_ERROR_CODE),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a [`NamedPipeIpcError`] via [`NamedPipeIpcError::win32_pipe_io`] from [`build_named_pipe_win32_io_error_params`].
#[must_use]
pub fn build_named_pipe_win32_io_error(
    overrides: NamedPipeWin32IoErrorParamsOverrides,
) -> NamedPipeIpcError {
    NamedPipeIpcError::win32_pipe_io(build_named_pipe_win32_io_error_params(overrides))
}

/// Optional field overrides for [`build_named_pipe_inner_entropy_error_params`] and [`build_named_pipe_inner_entropy_error`] (handed `source: EntropyError` is taken as leading parameter).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NamedPipeInnerEntropyErrorParamsOverrides {
    /// Optional replacement [`IpcUnconsumedInputs`].
    pub unconsumed_inputs: Option<IpcUnconsumedInputs>,
}

/// Builds valid [`NamedPipeInnerEntropyErrorParams`] taking handed `source: EntropyError` ahead of `overrides`.
#[must_use]
pub fn build_named_pipe_inner_entropy_error_params(
    source: EntropyError,
    overrides: NamedPipeInnerEntropyErrorParamsOverrides,
) -> NamedPipeInnerEntropyErrorParams {
    NamedPipeInnerEntropyErrorParams {
        source,
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a [`NamedPipeIpcError`] via [`NamedPipeIpcError::from_inner_entropy`] taking handed `source: EntropyError` ahead of `overrides`.
#[must_use]
pub fn build_named_pipe_inner_entropy_error(
    source: EntropyError,
    overrides: NamedPipeInnerEntropyErrorParamsOverrides,
) -> NamedPipeIpcError {
    NamedPipeIpcError::from_inner_entropy(build_named_pipe_inner_entropy_error_params(
        source, overrides,
    ))
}
