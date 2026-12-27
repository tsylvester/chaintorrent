//! Private `127.0.0.1` loopback TCP HTTP/1.1 listener and [`NpmPackageHostLoopbackServer`] handle for [`super`].

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::future::{Future, poll_fn};
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use package_host_port::declaration::{
    DecodeLoopbackRegistryParams, LoopbackHttpMethod, LoopbackRegistryView,
    PackageHostOperationKind,
};
use package_host_port::port::{
    IPackageHostPort, PackageHostInput, PackageHostOutput, PackageHostPortParams,
    PackageHostPortPayload,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::error::{
    LocalNpmPackageHostErrorParams, LoopbackTransportFailureKind, NpmPackageHostError,
    NpmPackageHostLocalCause,
};

use super::http_wire::{
    format_loopback_http_error_response, format_loopback_http_response, parse_loopback_http_request,
};
use super::interface::{
    FormatLoopbackHttpResponseParams, FormattedLoopbackHttpResponse,
    NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4, NpmPackageHostAdapter, NpmPackageHostLoopbackServer,
    ParseLoopbackHttpRequestParams, ShutdownLoopbackServerFuture, StartLoopbackListenerFuture,
    StartLoopbackListenerParams,
};

fn map_bind_io_error(error_kind: ErrorKind, bind_port: u16) -> NpmPackageHostError {
    let kind = if error_kind == ErrorKind::AddrInUse {
        LoopbackTransportFailureKind::BindAddressInUse
    } else if error_kind == ErrorKind::PermissionDenied {
        LoopbackTransportFailureKind::BindPermissionDenied
    } else if error_kind == ErrorKind::ConnectionReset {
        LoopbackTransportFailureKind::ConnectionReset
    } else if error_kind == ErrorKind::UnexpectedEof {
        LoopbackTransportFailureKind::UnexpectedEof
    } else {
        LoopbackTransportFailureKind::IoFailure
    };
    NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::LoopbackTransport {
            operation: PackageHostOperationKind::ServeLoopbackRequest,
            kind,
            bind_port,
        },
        misrouted_single_use_inputs: BTreeMap::new(),
    })
}

async fn read_bounded_http_request(
    stream: &mut TcpStream,
    max_read_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1_024];
    while buffer.len() < max_read_bytes {
        let remaining = max_read_bytes.saturating_sub(buffer.len());
        let to_read = remaining.min(chunk.len());
        let read_len = stream.read(&mut chunk[..to_read]).await?;
        if read_len == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read_len]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    Ok(buffer)
}

async fn handle_loopback_connection(
    adapter: Arc<NpmPackageHostAdapter>,
    params: StartLoopbackListenerParams,
    mut stream: TcpStream,
) {
    let deadline = Duration::from_millis(u64::from(adapter.settings().call_deadline_millis()));
    let ceiling = params.plan_params.pre_parse_ceiling;
    let max_read_bytes = usize::try_from(ceiling.max_bytes())
        .unwrap_or(usize::MAX)
        .saturating_add(1);

    let Ok(Ok(raw_bytes)) = tokio::time::timeout(
        deadline,
        read_bounded_http_request(&mut stream, max_read_bytes),
    )
    .await
    else {
        return;
    };

    let method_hint = if raw_bytes.starts_with(b"HEAD ") {
        LoopbackHttpMethod::Head
    } else {
        LoopbackHttpMethod::Get
    };

    let response = process_raw_loopback_bytes(&adapter, params, &raw_bytes, method_hint).await;
    let _ = tokio::time::timeout(deadline, async {
        let _ = stream.write_all(&response.raw_bytes).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

async fn process_raw_loopback_bytes(
    adapter: &Arc<NpmPackageHostAdapter>,
    params: StartLoopbackListenerParams,
    raw_bytes: &[u8],
    method_hint: LoopbackHttpMethod,
) -> FormattedLoopbackHttpResponse {
    let parse_params = ParseLoopbackHttpRequestParams {
        pre_parse_ceiling: params.plan_params.pre_parse_ceiling,
        authority_scope: params.plan_params.authority_scope,
        namespace: params.plan_params.namespace,
    };
    let loopback_request = match parse_loopback_http_request(parse_params, raw_bytes) {
        Ok(product) => product,
        Err(err) => return format_loopback_http_error_response(&err, method_hint),
    };

    let port_params = PackageHostPortParams {
        plan_params: params.plan_params,
    };
    let payload = PackageHostPortPayload {
        idempotency_key: params.base_execution_key.into_stage_idempotency_key(),
        input: PackageHostInput::ServeLoopbackRequest { loopback_request },
        single_use_inputs: BTreeMap::new(),
    };

    let output = match adapter.invoke(port_params, payload).await {
        Ok(out) => out,
        Err(port_err) => {
            if let Some(npm_err) = port_err.downcast_member_source::<NpmPackageHostError>() {
                return format_loopback_http_error_response(npm_err, method_hint);
            }
            let fallback = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
                cause: NpmPackageHostLocalCause::MalformedHttpRequest {
                    operation: PackageHostOperationKind::ServeLoopbackRequest,
                    raw_byte_length: raw_bytes.len(),
                },
                misrouted_single_use_inputs: BTreeMap::new(),
            });
            return format_loopback_http_error_response(&fallback, method_hint);
        }
    };

    let PackageHostOutput::LoopbackRequestServed { loopback_response } = output else {
        let fallback = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
            cause: NpmPackageHostLocalCause::MalformedHttpRequest {
                operation: PackageHostOperationKind::ServeLoopbackRequest,
                raw_byte_length: raw_bytes.len(),
            },
            misrouted_single_use_inputs: BTreeMap::new(),
        });
        return format_loopback_http_error_response(&fallback, method_hint);
    };

    let decoded = match loopback_response.decode_receipt(DecodeLoopbackRegistryParams {
        accepted_form: port_params.expected_output_forms().loopback_response,
    }) {
        Ok(decoded) => decoded,
        Err(decl_err) => {
            let err = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
                cause: NpmPackageHostLocalCause::PortDeclaration(decl_err),
                misrouted_single_use_inputs: BTreeMap::new(),
            });
            return format_loopback_http_error_response(&err, method_hint);
        }
    };

    let LoopbackRegistryView::OutboundResponse(response_view) = decoded else {
        let fallback = NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
            cause: NpmPackageHostLocalCause::MalformedHttpRequest {
                operation: PackageHostOperationKind::ServeLoopbackRequest,
                raw_byte_length: raw_bytes.len(),
            },
            misrouted_single_use_inputs: BTreeMap::new(),
        });
        return format_loopback_http_error_response(&fallback, method_hint);
    };

    match format_loopback_http_response(FormatLoopbackHttpResponseParams {
        method: method_hint,
        response: response_view,
    }) {
        Ok(formatted) => formatted,
        Err(err) => format_loopback_http_error_response(&err, method_hint),
    }
}

impl Debug for NpmPackageHostLoopbackServer {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NpmPackageHostLoopbackServer")
            .field("bind_ipv4", &NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4)
            .field("bound_port", &self.bound_port)
            .field("running", &self.task_handle.is_some())
            .finish()
    }
}

impl NpmPackageHostLoopbackServer {
    /// Returns the bound loopback port on `127.0.0.1`.
    #[must_use]
    pub const fn bound_port(&self) -> u16 {
        self.bound_port
    }

    /// Signals graceful loopback listener shutdown and awaits task completion (`XA-02`, `PR-01`).
    #[must_use]
    pub fn shutdown(mut self) -> ShutdownLoopbackServerFuture {
        let shutdown_tx = self.shutdown_tx.take();
        let task_handle = self.task_handle.take();
        Box::pin(async move {
            if let Some(tx) = shutdown_tx {
                let _ = tx.send(());
            }
            if let Some(handle) = task_handle {
                let _ = handle.await;
            }
        })
    }
}

impl NpmPackageHostAdapter {
    /// Binds a private loopback `127.0.0.1:<loopback_bind_port>` HTTP/1.1 listener serving read-only npm registry requests until [`NpmPackageHostLoopbackServer::shutdown`] (`XA-01`, `XA-02`, `PR-01`, `PR-09`).
    #[must_use]
    pub fn start_loopback_listener(
        self: &Arc<Self>,
        params: StartLoopbackListenerParams,
    ) -> StartLoopbackListenerFuture<'_> {
        Box::pin(async move {
            let bind_port = self.settings().loopback_bind_port();
            let listener = TcpListener::bind((NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4, bind_port))
                .await
                .map_err(|io_err| map_bind_io_error(io_err.kind(), bind_port))?;
            let bound_port = listener
                .local_addr()
                .map_err(|io_err| map_bind_io_error(io_err.kind(), bind_port))?
                .port();

            let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
            let adapter = Arc::clone(self);
            let task_handle = tokio::spawn(async move {
                loop {
                    let next_conn = poll_fn(|cx| {
                        if Pin::new(&mut shutdown_rx).poll(cx).is_ready() {
                            return Poll::Ready(None);
                        }
                        match listener.poll_accept(cx) {
                            Poll::Ready(Ok((stream, _peer_addr))) => Poll::Ready(Some(stream)),
                            Poll::Ready(Err(_)) => Poll::Ready(None),
                            Poll::Pending => Poll::Pending,
                        }
                    })
                    .await;
                    let Some(stream) = next_conn else {
                        break;
                    };
                    let conn_adapter = Arc::clone(&adapter);
                    tokio::spawn(async move {
                        handle_loopback_connection(conn_adapter, params, stream).await;
                    });
                }
            });

            Ok(NpmPackageHostLoopbackServer {
                bound_port,
                shutdown_tx: Some(shutdown_tx),
                task_handle: Some(task_handle),
            })
        })
    }
}
