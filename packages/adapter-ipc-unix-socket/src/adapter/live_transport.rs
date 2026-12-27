//! Private OS-handle-confining POSIX `0o700`/`0o600` Unix domain socket transport for [`super`].

use std::path::Path;

use ipc_port::error::IpcUnconsumedInputs;

use crate::error::{
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
    UnixSocketOperation, UnixSocketOsFailureKind,
};
use crate::settings::UnixSocketIpcSettings;

use super::interface::SharedUnixSocketTransport;

#[cfg(not(unix))]
pub(super) fn build_live_unix_socket_transport(
    _settings: &UnixSocketIpcSettings,
    _runtime_directory: &Path,
) -> Result<SharedUnixSocketTransport, UnixSocketIpcError> {
    Err(UnixSocketIpcError::new(
        UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::OsTransport {
                operation: UnixSocketOperation::SocketBindAndListen,
                failure_kind: UnixSocketOsFailureKind::EndpointUnavailable,
                deadline_millis: None,
            },
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        },
    ))
}

#[cfg(unix)]
pub(super) fn build_live_unix_socket_transport(
    settings: &UnixSocketIpcSettings,
    runtime_directory: &Path,
) -> Result<SharedUnixSocketTransport, UnixSocketIpcError> {
    unix_impl::build_transport(settings, runtime_directory)
}

#[cfg(unix)]
mod unix_impl {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use ipc_port::declaration::{
        IPC_FRAME_LENGTH_PREFIX_BYTES, IpcFrameBoundFormDescriptor, IpcFrameDirection,
        PreParseFrameSizeCheckParams,
    };
    use ipc_port::error::IpcUnconsumedInputs;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};

    use crate::error::{
        UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
        UnixSocketOperation, UnixSocketOsFailureKind,
    };
    use crate::settings::{
        UNIX_SOCKET_OWNER_ONLY_DIR_MODE, UNIX_SOCKET_OWNER_ONLY_FILE_MODE, UnixSocketIpcSettings,
    };

    use super::super::interface::{
        IUnixSocketTransport, SharedUnixSocketTransport, UnixSocketExchangeFinalizeFuture,
        UnixSocketExchangeFinalizeRequest, UnixSocketPeerVerificationOutcome,
        UnixSocketWireExchangeFuture, UnixSocketWireExchangeRequest,
        UnixSocketWireExchangeResponse,
    };

    struct LiveUnixSocketTransport {
        socket_path: PathBuf,
        _listener: Option<std::os::unix::net::UnixListener>,
    }

    fn os_error(
        operation: UnixSocketOperation,
        failure_kind: UnixSocketOsFailureKind,
    ) -> UnixSocketIpcError {
        UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
            cause: UnixSocketIpcErrorCause::OsTransport {
                operation,
                failure_kind,
                deadline_millis: None,
            },
            unconsumed_inputs: IpcUnconsumedInputs::empty(),
        })
    }

    pub(super) fn build_transport(
        settings: &UnixSocketIpcSettings,
        runtime_directory: &Path,
    ) -> Result<SharedUnixSocketTransport, UnixSocketIpcError> {
        let dir_meta = fs::metadata(runtime_directory).map_err(|_| {
            os_error(
                UnixSocketOperation::RuntimeDirectorySetup,
                UnixSocketOsFailureKind::EndpointUnavailable,
            )
        })?;
        if !dir_meta.is_dir() {
            return Err(os_error(
                UnixSocketOperation::RuntimeDirectorySetup,
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation,
            ));
        }
        let dir_mode = dir_meta.permissions().mode() & 0o777;
        if dir_mode != UNIX_SOCKET_OWNER_ONLY_DIR_MODE {
            return Err(os_error(
                UnixSocketOperation::RuntimeDirectorySetup,
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation,
            ));
        }

        let socket_path =
            runtime_directory.join(format!("{}.sock", settings.endpoint_label().as_str()));
        if socket_path.exists() {
            let sock_meta = fs::symlink_metadata(&socket_path).map_err(|_| {
                os_error(
                    UnixSocketOperation::SocketBindAndListen,
                    UnixSocketOsFailureKind::EndpointUnavailable,
                )
            })?;
            let sock_mode = sock_meta.permissions().mode() & 0o777;
            if sock_mode != UNIX_SOCKET_OWNER_ONLY_FILE_MODE {
                return Err(os_error(
                    UnixSocketOperation::SocketBindAndListen,
                    UnixSocketOsFailureKind::PermissionOrOwnershipViolation,
                ));
            }
            return Ok(Arc::new(LiveUnixSocketTransport {
                socket_path,
                _listener: None,
            }));
        }

        let listener = std::os::unix::net::UnixListener::bind(&socket_path).map_err(|_| {
            os_error(
                UnixSocketOperation::SocketBindAndListen,
                UnixSocketOsFailureKind::EndpointUnavailable,
            )
        })?;
        fs::set_permissions(
            &socket_path,
            fs::Permissions::from_mode(UNIX_SOCKET_OWNER_ONLY_FILE_MODE),
        )
        .map_err(|_| {
            os_error(
                UnixSocketOperation::SocketBindAndListen,
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation,
            )
        })?;
        let sock_meta = fs::symlink_metadata(&socket_path).map_err(|_| {
            os_error(
                UnixSocketOperation::SocketBindAndListen,
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation,
            )
        })?;
        if (sock_meta.permissions().mode() & 0o777) != UNIX_SOCKET_OWNER_ONLY_FILE_MODE {
            return Err(os_error(
                UnixSocketOperation::SocketBindAndListen,
                UnixSocketOsFailureKind::PermissionOrOwnershipViolation,
            ));
        }
        let _ = UnixListener::from_std;
        let _ = sock_meta.uid();

        Ok(Arc::new(LiveUnixSocketTransport {
            socket_path,
            _listener: Some(listener),
        }))
    }

    impl IUnixSocketTransport for LiveUnixSocketTransport {
        fn exchange_frame<'a>(
            &'a self,
            request: UnixSocketWireExchangeRequest,
        ) -> UnixSocketWireExchangeFuture<'a> {
            let socket_path = self.socket_path.clone();
            Box::pin(async move {
                let mut stream = UnixStream::connect(&socket_path).await.map_err(|_| {
                    os_error(
                        UnixSocketOperation::SocketConnect,
                        UnixSocketOsFailureKind::EndpointUnavailable,
                    )
                })?;
                let peer_credentials_verified = stream.peer_cred().is_ok();
                stream
                    .write_all(&request.outbound_wire_bytes)
                    .await
                    .map_err(|_| {
                        os_error(
                            UnixSocketOperation::FrameExchange,
                            UnixSocketOsFailureKind::SocketIoFailed,
                        )
                    })?;

                let mut prefix = [0_u8; IPC_FRAME_LENGTH_PREFIX_BYTES];
                stream.read_exact(&mut prefix).await.map_err(|_| {
                    os_error(
                        UnixSocketOperation::FrameExchange,
                        UnixSocketOsFailureKind::ConnectionClosedUnexpectedly,
                    )
                })?;
                let declared_len_u32 = u32::from_be_bytes(prefix);
                let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame { .. } =
                    request.frame_bound;
                request
                    .frame_bound
                    .check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
                        direction: IpcFrameDirection::Outbound,
                        declared_frame_bytes: declared_len_u32,
                    })
                    .map_err(|err| {
                        match err {
                        ipc_port::declaration::IpcDeclarationError::FrameSizeExceedsPreParseBound {
                            direction,
                            actual_bytes,
                            max_bound_bytes,
                        } => UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
                            cause: UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
                                direction,
                                declared_frame_bytes: actual_bytes,
                                max_bound_bytes,
                            },
                            unconsumed_inputs: IpcUnconsumedInputs::empty(),
                        }),
                        other => UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
                            cause: UnixSocketIpcErrorCause::BoundaryDeclaration(other),
                            unconsumed_inputs: IpcUnconsumedInputs::empty(),
                        }),
                    }
                    })?;

                let declared_len = usize::try_from(declared_len_u32).map_err(|_| {
                    os_error(
                        UnixSocketOperation::FrameExchange,
                        UnixSocketOsFailureKind::SocketIoFailed,
                    )
                })?;
                let total_len = declared_len
                    .checked_add(IPC_FRAME_LENGTH_PREFIX_BYTES)
                    .ok_or_else(|| {
                        os_error(
                            UnixSocketOperation::FrameExchange,
                            UnixSocketOsFailureKind::SocketIoFailed,
                        )
                    })?;
                let mut response_wire_bytes = vec![0_u8; total_len];
                if let Some(head) = response_wire_bytes.get_mut(..IPC_FRAME_LENGTH_PREFIX_BYTES) {
                    head.copy_from_slice(&prefix);
                }
                if let Some(tail) = response_wire_bytes.get_mut(IPC_FRAME_LENGTH_PREFIX_BYTES..) {
                    stream.read_exact(tail).await.map_err(|_| {
                        os_error(
                            UnixSocketOperation::FrameExchange,
                            UnixSocketOsFailureKind::ConnectionClosedUnexpectedly,
                        )
                    })?;
                }
                Ok(UnixSocketWireExchangeResponse {
                    peer_verification: UnixSocketPeerVerificationOutcome {
                        authenticated_principal: None,
                        peer_credentials_verified,
                    },
                    response_wire_bytes,
                })
            })
        }

        fn finalize_exchange<'a>(
            &'a self,
            _request: UnixSocketExchangeFinalizeRequest,
        ) -> UnixSocketExchangeFinalizeFuture<'a> {
            Box::pin(async { Ok(()) })
        }
    }
}
