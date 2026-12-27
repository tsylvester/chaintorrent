//! Non-blocking `tokio::net::TcpStream` (BEP-3 HTTP) and `tokio::net::UdpSocket` (BEP-15 UDP)
//! single-endpoint announce transport helpers for [`super::invoke`].

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::swarm_locators::CandidatePeerEndpoint;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket, lookup_host};

use crate::error::{
    TrackerDiscoveryError, TrackerProtocolRefusalReason, TrackerProtocolResponseErrorParams,
    TrackerProtocolScheme, TrackerSocketStage, TrackerSocketTransportErrorParams,
};
use crate::settings::TrackerEndpointUrl;

use super::bencode::{
    build_http_announce_request, find_header_end, parse_content_length_from_headers,
    parse_http_tracker_response,
};
use super::interface::{TRACKER_BTIH_V1_BYTE_LENGTH, TrackerDiscoveryAdapter};
use super::udp_bep15::{
    build_bep15_announce_request, build_bep15_connect_request, derive_bep15_tx_id,
    parse_bep15_announce_response, parse_bep15_connect_response,
};

const MAX_NONBLOCKING_RECV_POLLS: usize = 4_096_usize;
const OS_YIELD_POLL_STRIDE: usize = 16_usize;
const MAX_HTTP_HEADER_OVERHEAD_BYTES: usize = 8_192_usize;
const HTTP_READ_CHUNK_BYTES: usize = 4_096_usize;
const WSAEMSGSIZE_RAW_OS_CODE: i32 = 10_040_i32;

pub(super) struct UdpAnnounceParams<'a> {
    pub(super) url: &'a TrackerEndpointUrl,
    pub(super) endpoint_index: usize,
    pub(super) attempt_index: u8,
    pub(super) info_hash: [u8; TRACKER_BTIH_V1_BYTE_LENGTH],
    pub(super) effective_limit: usize,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) initial_monotonic_millis: u64,
    pub(super) deadline_monotonic_millis: u64,
}

struct UdpRecvParams {
    max_udp_bytes: usize,
    endpoint_index: usize,
    idempotency_key: StageIdempotencyKey,
    initial_monotonic_millis: u64,
    deadline_monotonic_millis: u64,
}

fn local_udp_bind_addr_for(target: SocketAddr) -> SocketAddr {
    match target.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(v6) if v6.is_loopback() => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

impl TrackerDiscoveryAdapter {
    pub(super) async fn announce_http_endpoint(
        &self,
        url: &TrackerEndpointUrl,
        endpoint_index: usize,
        info_hash: [u8; TRACKER_BTIH_V1_BYTE_LENGTH],
        effective_limit: usize,
    ) -> Result<Vec<CandidatePeerEndpoint>, TrackerDiscoveryError> {
        let mut stream = TcpStream::connect((url.host(), url.port()))
            .await
            .map_err(|_| {
                TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                    scheme: TrackerProtocolScheme::Http,
                    stage: TrackerSocketStage::Connect,
                    endpoint_index,
                })
            })?;

        let request_bytes = build_http_announce_request(url, info_hash, effective_limit);
        stream.write_all(&request_bytes).await.map_err(|_| {
            TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                scheme: TrackerProtocolScheme::Http,
                stage: TrackerSocketStage::Send,
                endpoint_index,
            })
        })?;

        let max_body_bytes =
            usize::try_from(self.settings.max_http_response_bytes()).unwrap_or(usize::MAX);
        let max_total_bytes = max_body_bytes.saturating_add(MAX_HTTP_HEADER_OVERHEAD_BYTES);
        let mut response_buf = Vec::new();
        let mut chunk = [0_u8; HTTP_READ_CHUNK_BYTES];

        loop {
            let read_len = stream.read(&mut chunk).await.map_err(|_| {
                TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                    scheme: TrackerProtocolScheme::Http,
                    stage: TrackerSocketStage::Receive,
                    endpoint_index,
                })
            })?;
            if read_len == 0 {
                break;
            }
            response_buf.extend_from_slice(&chunk[..read_len]);
            if let Some(header_end) = find_header_end(&response_buf) {
                let body_so_far = response_buf.len().saturating_sub(header_end);
                if body_so_far > max_body_bytes {
                    return Err(TrackerDiscoveryError::protocol_response(
                        TrackerProtocolResponseErrorParams {
                            scheme: TrackerProtocolScheme::Http,
                            reason: TrackerProtocolRefusalReason::OversizedResponse,
                            endpoint_index,
                            status_code: None,
                        },
                    ));
                }
                if let Some(expected_len) =
                    parse_content_length_from_headers(&response_buf[..header_end])
                {
                    if expected_len > max_body_bytes {
                        return Err(TrackerDiscoveryError::protocol_response(
                            TrackerProtocolResponseErrorParams {
                                scheme: TrackerProtocolScheme::Http,
                                reason: TrackerProtocolRefusalReason::OversizedResponse,
                                endpoint_index,
                                status_code: None,
                            },
                        ));
                    }
                    if body_so_far >= expected_len {
                        break;
                    }
                }
            } else if response_buf.len() > max_total_bytes {
                return Err(TrackerDiscoveryError::protocol_response(
                    TrackerProtocolResponseErrorParams {
                        scheme: TrackerProtocolScheme::Http,
                        reason: TrackerProtocolRefusalReason::OversizedResponse,
                        endpoint_index,
                        status_code: None,
                    },
                ));
            }
        }

        if response_buf.is_empty() {
            return Err(TrackerDiscoveryError::socket_transport(
                TrackerSocketTransportErrorParams {
                    scheme: TrackerProtocolScheme::Http,
                    stage: TrackerSocketStage::Receive,
                    endpoint_index,
                },
            ));
        }

        parse_http_tracker_response(&response_buf, max_body_bytes).map_err(|err| {
            TrackerDiscoveryError::protocol_response(TrackerProtocolResponseErrorParams {
                scheme: TrackerProtocolScheme::Http,
                reason: err.reason,
                endpoint_index,
                status_code: err.status_code,
            })
        })
    }

    async fn recv_udp_datagram(
        &self,
        socket: &UdpSocket,
        recv_buf: &mut [u8],
        params: UdpRecvParams,
    ) -> Result<(usize, u64), TrackerDiscoveryError> {
        let mut last_observed_monotonic_millis = params.initial_monotonic_millis;
        let mut stationary_clock_polls: usize = 0;

        loop {
            match socket.try_recv(recv_buf) {
                Ok(len) => {
                    if len > params.max_udp_bytes {
                        return Err(TrackerDiscoveryError::protocol_response(
                            TrackerProtocolResponseErrorParams {
                                scheme: TrackerProtocolScheme::Udp,
                                reason: TrackerProtocolRefusalReason::OversizedResponse,
                                endpoint_index: params.endpoint_index,
                                status_code: None,
                            },
                        ));
                    }
                    return Ok((len, last_observed_monotonic_millis));
                }
                Err(io_err) if io_err.kind() == ErrorKind::WouldBlock => {
                    let now_monotonic_millis = self.enforce_deadline(
                        params.idempotency_key,
                        params.deadline_monotonic_millis,
                        TrackerProtocolScheme::Udp,
                        params.endpoint_index,
                    )?;
                    if now_monotonic_millis > last_observed_monotonic_millis {
                        last_observed_monotonic_millis = now_monotonic_millis;
                        stationary_clock_polls = 0;
                    } else {
                        stationary_clock_polls = stationary_clock_polls.saturating_add(1);
                        if stationary_clock_polls >= MAX_NONBLOCKING_RECV_POLLS {
                            break;
                        }
                    }
                    if stationary_clock_polls.is_multiple_of(OS_YIELD_POLL_STRIDE) {
                        std::thread::yield_now();
                    }
                    tokio::task::yield_now().await;
                }
                Err(io_err) if io_err.raw_os_error() == Some(WSAEMSGSIZE_RAW_OS_CODE) => {
                    return Err(TrackerDiscoveryError::protocol_response(
                        TrackerProtocolResponseErrorParams {
                            scheme: TrackerProtocolScheme::Udp,
                            reason: TrackerProtocolRefusalReason::OversizedResponse,
                            endpoint_index: params.endpoint_index,
                            status_code: None,
                        },
                    ));
                }
                Err(_) => {
                    return Err(TrackerDiscoveryError::socket_transport(
                        TrackerSocketTransportErrorParams {
                            scheme: TrackerProtocolScheme::Udp,
                            stage: TrackerSocketStage::Receive,
                            endpoint_index: params.endpoint_index,
                        },
                    ));
                }
            }
        }
        Err(TrackerDiscoveryError::socket_transport(
            TrackerSocketTransportErrorParams {
                scheme: TrackerProtocolScheme::Udp,
                stage: TrackerSocketStage::Receive,
                endpoint_index: params.endpoint_index,
            },
        ))
    }

    pub(super) async fn announce_udp_endpoint(
        &self,
        params: UdpAnnounceParams<'_>,
    ) -> Result<Vec<CandidatePeerEndpoint>, TrackerDiscoveryError> {
        let mut resolved = lookup_host((params.url.host(), params.url.port()))
            .await
            .map_err(|_| {
                TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                    scheme: TrackerProtocolScheme::Udp,
                    stage: TrackerSocketStage::Connect,
                    endpoint_index: params.endpoint_index,
                })
            })?;
        let Some(target_addr) = resolved.next() else {
            return Err(TrackerDiscoveryError::socket_transport(
                TrackerSocketTransportErrorParams {
                    scheme: TrackerProtocolScheme::Udp,
                    stage: TrackerSocketStage::Connect,
                    endpoint_index: params.endpoint_index,
                },
            ));
        };

        let socket = UdpSocket::bind(local_udp_bind_addr_for(target_addr))
            .await
            .map_err(|_| {
                TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                    scheme: TrackerProtocolScheme::Udp,
                    stage: TrackerSocketStage::Bind,
                    endpoint_index: params.endpoint_index,
                })
            })?;
        socket.connect(target_addr).await.map_err(|_| {
            TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                scheme: TrackerProtocolScheme::Udp,
                stage: TrackerSocketStage::Connect,
                endpoint_index: params.endpoint_index,
            })
        })?;

        let max_udp_bytes = usize::from(self.settings.max_udp_datagram_bytes());
        let mut recv_buf = vec![0_u8; max_udp_bytes.saturating_add(1)];

        // Step 1: BEP-15 Connect
        let connect_tx_id = derive_bep15_tx_id(
            params.info_hash,
            params.attempt_index,
            params.endpoint_index,
            0,
        );
        let connect_req = build_bep15_connect_request(connect_tx_id);
        socket.send(&connect_req).await.map_err(|_| {
            TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                scheme: TrackerProtocolScheme::Udp,
                stage: TrackerSocketStage::Send,
                endpoint_index: params.endpoint_index,
            })
        })?;
        let (connect_len, observed_monotonic_millis) = self
            .recv_udp_datagram(
                &socket,
                &mut recv_buf,
                UdpRecvParams {
                    max_udp_bytes,
                    endpoint_index: params.endpoint_index,
                    idempotency_key: params.idempotency_key,
                    initial_monotonic_millis: params.initial_monotonic_millis,
                    deadline_monotonic_millis: params.deadline_monotonic_millis,
                },
            )
            .await?;
        let connection_id = parse_bep15_connect_response(&recv_buf[..connect_len], connect_tx_id)
            .map_err(|reason| {
            TrackerDiscoveryError::protocol_response(TrackerProtocolResponseErrorParams {
                scheme: TrackerProtocolScheme::Udp,
                reason,
                endpoint_index: params.endpoint_index,
                status_code: None,
            })
        })?;

        // Step 2: BEP-15 Announce
        let announce_tx_id = derive_bep15_tx_id(
            params.info_hash,
            params.attempt_index,
            params.endpoint_index,
            1,
        );
        let announce_req = build_bep15_announce_request(
            connection_id,
            announce_tx_id,
            params.info_hash,
            params.effective_limit,
        );
        socket.send(&announce_req).await.map_err(|_| {
            TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                scheme: TrackerProtocolScheme::Udp,
                stage: TrackerSocketStage::Send,
                endpoint_index: params.endpoint_index,
            })
        })?;
        let (announce_len, _) = self
            .recv_udp_datagram(
                &socket,
                &mut recv_buf,
                UdpRecvParams {
                    max_udp_bytes,
                    endpoint_index: params.endpoint_index,
                    idempotency_key: params.idempotency_key,
                    initial_monotonic_millis: observed_monotonic_millis,
                    deadline_monotonic_millis: params.deadline_monotonic_millis,
                },
            )
            .await?;
        parse_bep15_announce_response(
            &recv_buf[..announce_len],
            announce_tx_id,
            target_addr.is_ipv6(),
        )
        .map_err(|reason| {
            TrackerDiscoveryError::protocol_response(TrackerProtocolResponseErrorParams {
                scheme: TrackerProtocolScheme::Udp,
                reason,
                endpoint_index: params.endpoint_index,
                status_code: None,
            })
        })
    }
}
