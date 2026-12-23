//! Local-only IPC sink endpoint syntax validation and inspection methods for [`super::EscalationSinkEndpoint`] (`XA-04`, `RO-05`).

use super::interface::{
    EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkEndpointReturn,
    EscalationSinkTransportKind, IpcOperatorEscalationSettingsError,
    MAX_UNIX_SOCKET_ENDPOINT_BYTES, MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
    MIN_UNIX_SOCKET_ENDPOINT_BYTES, MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
    WINDOWS_NAMED_PIPE_LOCAL_PREFIX,
};

fn has_forbidden_shared_endpoint_delimiters(address: &str) -> bool {
    address.contains("://")
        || address.contains('?')
        || address.contains('#')
        || address.contains('@')
}

fn is_valid_unix_socket_endpoint_syntax(address: &str) -> bool {
    if address.ends_with('/') || address.contains('\\') {
        return false;
    }
    let Some(after_root) = address.strip_prefix('/') else {
        return false;
    };
    after_root
        .split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn is_valid_windows_named_pipe_syntax(address: &str) -> bool {
    let Some(suffix) = address.strip_prefix(WINDOWS_NAMED_PIPE_LOCAL_PREFIX) else {
        return false;
    };
    !suffix
        .chars()
        .any(|ch| matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

impl EscalationSinkEndpoint {
    /// Narrows an untrusted local IPC sink endpoint address under `params.transport` (`XA-04`, `RO-05`).
    pub fn try_new(params: EscalationSinkEndpointParams) -> EscalationSinkEndpointReturn {
        let transport = params.transport;
        let address = params.address;

        if address.is_empty() {
            return Err(IpcOperatorEscalationSettingsError::EmptySinkEndpoint { transport });
        }

        if address.trim() != address || address.chars().any(|ch| ch.is_ascii_control()) {
            return Err(
                IpcOperatorEscalationSettingsError::SinkEndpointWhitespaceOrControl { transport },
            );
        }

        let (min_bytes, max_bytes) = match transport {
            EscalationSinkTransportKind::UnixDomainSocket => (
                MIN_UNIX_SOCKET_ENDPOINT_BYTES,
                MAX_UNIX_SOCKET_ENDPOINT_BYTES,
            ),
            EscalationSinkTransportKind::WindowsNamedPipe => (
                MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
                MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
            ),
        };
        let actual_bytes = address.len();
        if actual_bytes < min_bytes || actual_bytes > max_bytes {
            return Err(
                IpcOperatorEscalationSettingsError::SinkEndpointLengthOutOfBounds {
                    transport,
                    actual_bytes,
                    min_bytes,
                    max_bytes,
                },
            );
        }

        let syntax_valid = if has_forbidden_shared_endpoint_delimiters(&address) {
            false
        } else {
            match transport {
                EscalationSinkTransportKind::UnixDomainSocket => {
                    is_valid_unix_socket_endpoint_syntax(&address)
                }
                EscalationSinkTransportKind::WindowsNamedPipe => {
                    is_valid_windows_named_pipe_syntax(&address)
                }
            }
        };

        if !syntax_valid {
            return Err(
                IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax { transport },
            );
        }

        Ok(Self { transport, address })
    }

    /// Returns the validated local IPC sink transport kind.
    #[must_use]
    pub const fn transport(&self) -> EscalationSinkTransportKind {
        self.transport
    }

    /// Borrows the validated local IPC sink endpoint address string.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }
}
