//! Platform-native non-blocking local IPC stream connection and bounded length-prefixed frame exchange for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use std::time::Duration;

use operator_escalation_port::declaration::OperatorEscalationDeclarationError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{
    IpcEscalationCallPhase, IpcOperatorEscalationErrorCause, IpcTransportFailureKind,
    IpcTransportPhase,
};
use crate::settings::{EscalationSinkEndpoint, EscalationSinkTransportKind};

use super::interface::{
    ESCALATION_IPC_FRAME_PREFIX_BYTES, IPC_REQUEST_HEADER_PAYLOAD_BYTES,
    IPC_RESPONSE_STATUS_PAYLOAD_BYTES, InternalWireReturn, IpcWireResponse,
};
use super::telemetry::emit_setting_event;
use super::wire::decode_response_status;

pub(super) enum LocalIpcStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    NamedPipe(tokio::net::windows::named_pipe::NamedPipeClient),
}

const CONNECT_FAST_YIELD_RETRIES: u8 = 4;
const CONNECT_INITIAL_BACKOFF_MILLIS: u64 = 1;
const CONNECT_MAX_BACKOFF_MILLIS: u64 = 10;

async fn backoff_transient_connect(fast_retries: &mut u8, backoff_millis: &mut u64) {
    if *fast_retries < CONNECT_FAST_YIELD_RETRIES {
        *fast_retries = fast_retries.saturating_add(1_u8);
        tokio::task::yield_now().await;
    } else {
        let wait_millis = *backoff_millis;
        *backoff_millis = backoff_millis
            .saturating_mul(2_u64)
            .min(CONNECT_MAX_BACKOFF_MILLIS);
        tokio::time::sleep(Duration::from_millis(wait_millis)).await;
    }
}

#[cfg(unix)]
async fn connect_platform(
    endpoint: &EscalationSinkEndpoint,
) -> Result<LocalIpcStream, IpcTransportFailureKind> {
    match endpoint.transport() {
        EscalationSinkTransportKind::UnixDomainSocket => {
            let mut fast_retries = 0_u8;
            let mut backoff_millis = CONNECT_INITIAL_BACKOFF_MILLIS;
            loop {
                match tokio::net::UnixStream::connect(endpoint.address()).await {
                    Ok(stream) => return Ok(LocalIpcStream::Unix(stream)),
                    Err(err)
                        if err.kind() == std::io::ErrorKind::WouldBlock
                            || err.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        backoff_transient_connect(&mut fast_retries, &mut backoff_millis).await;
                    }
                    Err(err) => {
                        return Err(IpcTransportFailureKind::from_io_error_kind(err.kind()));
                    }
                }
            }
        }
        EscalationSinkTransportKind::WindowsNamedPipe => {
            Err(IpcTransportFailureKind::EndpointMissing)
        }
    }
}

#[cfg(windows)]
async fn connect_platform(
    endpoint: &EscalationSinkEndpoint,
) -> Result<LocalIpcStream, IpcTransportFailureKind> {
    const WINDOWS_ERROR_PIPE_BUSY: i32 = 231;
    match endpoint.transport() {
        EscalationSinkTransportKind::WindowsNamedPipe => {
            let mut fast_retries = 0_u8;
            let mut backoff_millis = CONNECT_INITIAL_BACKOFF_MILLIS;
            loop {
                match tokio::net::windows::named_pipe::ClientOptions::new().open(endpoint.address())
                {
                    Ok(client) => return Ok(LocalIpcStream::NamedPipe(client)),
                    Err(err) if err.raw_os_error() == Some(WINDOWS_ERROR_PIPE_BUSY) => {
                        backoff_transient_connect(&mut fast_retries, &mut backoff_millis).await;
                    }
                    Err(err) => {
                        return Err(IpcTransportFailureKind::from_io_error_kind(err.kind()));
                    }
                }
            }
        }
        EscalationSinkTransportKind::UnixDomainSocket => {
            Err(IpcTransportFailureKind::EndpointMissing)
        }
    }
}

pub(super) async fn connect_local_ipc(
    endpoint: &EscalationSinkEndpoint,
    call_deadline: Duration,
    call_deadline_millis: u64,
    phase: IpcTransportPhase,
) -> InternalWireReturn<LocalIpcStream> {
    match tokio::time::timeout(call_deadline, connect_platform(endpoint)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(failure_kind)) => Err(IpcOperatorEscalationErrorCause::Transport {
            phase,
            failure_kind,
        }),
        Err(_elapsed) => {
            emit_setting_event("call_deadline_millis", call_deadline_millis);
            Err(IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: phase.to_call_phase(),
                deadline_millis: call_deadline_millis,
            })
        }
    }
}

pub(super) struct ExchangeFramesParams<'a> {
    pub(super) header: &'a [u8; IPC_REQUEST_HEADER_PAYLOAD_BYTES],
    pub(super) alert_bytes: Option<&'a [u8]>,
    pub(super) max_receipt_frame_bytes: usize,
    pub(super) call_deadline: Duration,
    pub(super) call_deadline_millis: u64,
}

async fn exchange_on_stream<S>(
    stream: &mut S,
    header: &[u8; IPC_REQUEST_HEADER_PAYLOAD_BYTES],
    alert_bytes: Option<&[u8]>,
    max_receipt_frame_bytes: usize,
) -> InternalWireReturn<IpcWireResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let header_len = u32::try_from(IPC_REQUEST_HEADER_PAYLOAD_BYTES).map_err(|_| {
        IpcOperatorEscalationErrorCause::Transport {
            phase: IpcTransportPhase::ActiveFrameExchange,
            failure_kind: IpcTransportFailureKind::PlatformIoFault,
        }
    })?;
    stream
        .write_all(&header_len.to_le_bytes())
        .await
        .map_err(active_io_err)?;
    stream.write_all(header).await.map_err(active_io_err)?;

    if let Some(alert_payload) = alert_bytes {
        let alert_len = u32::try_from(alert_payload.len()).map_err(|_| {
            IpcOperatorEscalationErrorCause::Transport {
                phase: IpcTransportPhase::ActiveFrameExchange,
                failure_kind: IpcTransportFailureKind::PlatformIoFault,
            }
        })?;
        stream
            .write_all(&alert_len.to_le_bytes())
            .await
            .map_err(active_io_err)?;
        stream
            .write_all(alert_payload)
            .await
            .map_err(active_io_err)?;
    }
    stream.flush().await.map_err(active_io_err)?;

    let mut status_prefix = [0_u8; ESCALATION_IPC_FRAME_PREFIX_BYTES];
    stream
        .read_exact(&mut status_prefix)
        .await
        .map_err(active_io_err)?;
    let status_len = usize::try_from(u32::from_le_bytes(status_prefix)).map_err(|_| {
        IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::InFlightDispatch,
            source: Box::new(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: IPC_RESPONSE_STATUS_PAYLOAD_BYTES,
                    remaining_bytes: 0_usize,
                },
            ),
        }
    })?;
    if status_len != IPC_RESPONSE_STATUS_PAYLOAD_BYTES {
        return Err(IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::InFlightDispatch,
            source: Box::new(
                OperatorEscalationDeclarationError::TruncatedCanonicalFrame {
                    expected_min_bytes: IPC_RESPONSE_STATUS_PAYLOAD_BYTES,
                    remaining_bytes: status_len,
                },
            ),
        });
    }

    let mut status_buf = [0_u8; IPC_RESPONSE_STATUS_PAYLOAD_BYTES];
    stream
        .read_exact(&mut status_buf)
        .await
        .map_err(active_io_err)?;
    let decoded_status = decode_response_status(&status_buf)?;

    let receipt_bytes = if decoded_status.status.carries_receipt_frame() {
        let mut receipt_prefix = [0_u8; ESCALATION_IPC_FRAME_PREFIX_BYTES];
        stream
            .read_exact(&mut receipt_prefix)
            .await
            .map_err(active_io_err)?;
        let raw_receipt_len = u32::from_le_bytes(receipt_prefix);
        let receipt_len = usize::try_from(raw_receipt_len).unwrap_or(usize::MAX);
        let announced_bytes = ESCALATION_IPC_FRAME_PREFIX_BYTES.saturating_add(receipt_len);
        if announced_bytes > max_receipt_frame_bytes {
            emit_setting_event(
                "max_receipt_frame_bytes",
                u64::try_from(announced_bytes).unwrap_or(u64::MAX),
            );
            return Err(IpcOperatorEscalationErrorCause::ReceiptFrameTooLarge {
                announced_bytes,
                max_frame_bytes: max_receipt_frame_bytes,
            });
        }
        let mut receipt_buf = vec![0_u8; receipt_len];
        stream
            .read_exact(&mut receipt_buf)
            .await
            .map_err(active_io_err)?;
        Some(receipt_buf)
    } else {
        None
    };

    Ok(IpcWireResponse {
        status: decoded_status.status,
        detail_code: decoded_status.detail_code,
        auxiliary_u64: decoded_status.auxiliary_u64,
        receipt_bytes,
    })
}

fn active_io_err(err: std::io::Error) -> IpcOperatorEscalationErrorCause {
    IpcOperatorEscalationErrorCause::Transport {
        phase: IpcTransportPhase::ActiveFrameExchange,
        failure_kind: IpcTransportFailureKind::from_io_error_kind(err.kind()),
    }
}

pub(super) async fn exchange_frames_with_deadline(
    stream: &mut LocalIpcStream,
    params: ExchangeFramesParams<'_>,
) -> InternalWireReturn<IpcWireResponse> {
    let exchange_fut = async {
        match stream {
            #[cfg(unix)]
            LocalIpcStream::Unix(s) => {
                exchange_on_stream(
                    s,
                    params.header,
                    params.alert_bytes,
                    params.max_receipt_frame_bytes,
                )
                .await
            }
            #[cfg(windows)]
            LocalIpcStream::NamedPipe(s) => {
                exchange_on_stream(
                    s,
                    params.header,
                    params.alert_bytes,
                    params.max_receipt_frame_bytes,
                )
                .await
            }
        }
    };
    match tokio::time::timeout(params.call_deadline, exchange_fut).await {
        Ok(res) => res,
        Err(_elapsed) => {
            emit_setting_event("call_deadline_millis", params.call_deadline_millis);
            Err(IpcOperatorEscalationErrorCause::CallDeadlineElapsed {
                phase: IpcEscalationCallPhase::InFlightDispatch,
                deadline_millis: params.call_deadline_millis,
            })
        }
    }
}
