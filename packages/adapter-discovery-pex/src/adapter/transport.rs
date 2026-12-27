//! Private `tokio::net` implementation of [`super::IPexExchangeTransport`] confining all OS
//! socket handles and `std::io::Error` values strictly inside `adapter-discovery-pex`.

use std::io::ErrorKind;

use tokio::net::TcpStream;

use crate::error::{
    PexDiscoveryError, PexSocketFailureClass, PexSocketOperationKind, PexSocketTransportErrorParams,
};

use super::interface::{
    IPexExchangeTransport, PexExchangeRoundFuture, PexExchangeRoundOutput, PexExchangeRoundParams,
    PexExchangeRoundPayload, TokioPexExchangeTransport, TokioPexExchangeTransportParams,
};

impl TokioPexExchangeTransport {
    /// Constructs a [`TokioPexExchangeTransport`] from configured seed-peer socket addresses with
    /// zero live socket handles and zero network I/O at construction.
    #[must_use]
    pub fn new(params: TokioPexExchangeTransportParams) -> Self {
        Self {
            seed_peers: params.seed_peers,
        }
    }
}

fn map_io_error(operation: PexSocketOperationKind, error: &std::io::Error) -> PexDiscoveryError {
    let kind = error.kind();
    let failure_class = if kind == ErrorKind::PermissionDenied {
        PexSocketFailureClass::PermissionDenied
    } else if kind == ErrorKind::AddrInUse {
        PexSocketFailureClass::AddressInUse
    } else if kind == ErrorKind::AddrNotAvailable {
        PexSocketFailureClass::AddressUnavailable
    } else if kind == ErrorKind::NetworkUnreachable || kind == ErrorKind::HostUnreachable {
        PexSocketFailureClass::NetworkUnreachable
    } else if kind == ErrorKind::ConnectionRefused
        || kind == ErrorKind::ConnectionReset
        || kind == ErrorKind::ConnectionAborted
        || kind == ErrorKind::BrokenPipe
        || kind == ErrorKind::NotConnected
    {
        PexSocketFailureClass::ConnectionRefusedOrReset
    } else if kind == ErrorKind::TimedOut {
        PexSocketFailureClass::TimedOut
    } else {
        PexSocketFailureClass::OtherIo
    };
    PexDiscoveryError::socket_transport(PexSocketTransportErrorParams {
        operation,
        failure_class,
    })
}

async fn write_all_btih(stream: &TcpStream, btih: &[u8]) -> Result<(), PexDiscoveryError> {
    let mut written: usize = 0;
    while written < btih.len() {
        stream
            .writable()
            .await
            .map_err(|err| map_io_error(PexSocketOperationKind::Send, &err))?;
        let remaining = btih.get(written..).unwrap_or(&[]);
        match stream.try_write(remaining) {
            Ok(0) => {
                return Err(PexDiscoveryError::socket_transport(
                    PexSocketTransportErrorParams {
                        operation: PexSocketOperationKind::Send,
                        failure_class: PexSocketFailureClass::ConnectionRefusedOrReset,
                    },
                ));
            }
            Ok(count) => {
                written = written.saturating_add(count);
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) => return Err(map_io_error(PexSocketOperationKind::Send, &err)),
        }
    }
    Ok(())
}

async fn read_bounded_frame(
    stream: &TcpStream,
    max_pex_message_bytes: u16,
) -> Result<Vec<u8>, PexDiscoveryError> {
    let read_cap = usize::from(max_pex_message_bytes).saturating_add(1);
    let mut frame = Vec::new();
    let mut scratch = [0_u8; 512];
    while frame.len() < read_cap {
        stream
            .readable()
            .await
            .map_err(|err| map_io_error(PexSocketOperationKind::Receive, &err))?;
        let remaining_cap = read_cap.saturating_sub(frame.len());
        let chunk_len = remaining_cap.min(scratch.len());
        match stream.try_read(&mut scratch[..chunk_len]) {
            Ok(0) => break,
            Ok(count) => {
                frame.extend_from_slice(&scratch[..count]);
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) => return Err(map_io_error(PexSocketOperationKind::Receive, &err)),
        }
    }
    Ok(frame)
}

impl IPexExchangeTransport for TokioPexExchangeTransport {
    fn exchange_round<'a>(
        &'a self,
        params: PexExchangeRoundParams,
        payload: PexExchangeRoundPayload,
    ) -> PexExchangeRoundFuture<'a> {
        Box::pin(async move {
            if self.seed_peers.is_empty() {
                return Ok(PexExchangeRoundOutput {
                    raw_frames: Vec::new(),
                    contacted_partner_count: 0,
                });
            }

            let fan_out_limit = usize::from(params.max_peer_fan_out);
            let mut raw_frames = Vec::new();
            let mut contacted_partner_count: u8 = 0;

            for &addr in self.seed_peers.iter().take(fan_out_limit) {
                let stream = TcpStream::connect(addr)
                    .await
                    .map_err(|err| map_io_error(PexSocketOperationKind::Connect, &err))?;
                stream
                    .set_nodelay(true)
                    .map_err(|err| map_io_error(PexSocketOperationKind::SetSocketOption, &err))?;
                write_all_btih(&stream, &payload.btih).await?;
                let frame = read_bounded_frame(&stream, params.max_pex_message_bytes).await?;
                contacted_partner_count = contacted_partner_count.saturating_add(1);
                if !frame.is_empty() {
                    raw_frames.push(frame);
                }
            }

            Ok(PexExchangeRoundOutput {
                raw_frames,
                contacted_partner_count,
            })
        })
    }
}
