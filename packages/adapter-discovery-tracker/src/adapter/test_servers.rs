//! Deterministic loopback BEP-3 HTTP and BEP-15 UDP tracker test servers for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use super::{
    TRACKER_BEP15_ACTION_ANNOUNCE, TRACKER_BEP15_ACTION_CONNECT, TRACKER_BEP15_ACTION_ERROR,
};

pub(super) fn encode_bencode_compact_peers_body(peers: &[CandidatePeerEndpoint]) -> Vec<u8> {
    let mut v4_bytes = Vec::new();
    let mut v6_bytes = Vec::new();
    for peer in peers {
        match peer {
            CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint { octets, port }) => {
                v4_bytes.extend_from_slice(octets);
                v4_bytes.extend_from_slice(&port.to_be_bytes());
            }
            CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint { octets, port }) => {
                v6_bytes.extend_from_slice(octets);
                v6_bytes.extend_from_slice(&port.to_be_bytes());
            }
            CandidatePeerEndpoint::OverlayRelay(_) => {}
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"d8:intervali1800e");
    out.extend_from_slice(format!("5:peers{}:", v4_bytes.len()).as_bytes());
    out.extend_from_slice(&v4_bytes);
    if !v6_bytes.is_empty() {
        out.extend_from_slice(format!("6:peers6{}:", v6_bytes.len()).as_bytes());
        out.extend_from_slice(&v6_bytes);
    }
    out.push(b'e');
    out
}

pub(super) fn build_http_ok_response(body: &[u8]) -> Vec<u8> {
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(body);
    resp
}

#[derive(Clone, Debug)]
pub(super) enum MockHttpReplyMode {
    Peers(Vec<CandidatePeerEndpoint>),
    RawResponse(Vec<u8>),
    DropConnection,
}

pub(super) struct LoopbackHttpTrackerServer {
    pub(super) addr: SocketAddr,
    pub(super) mode: Arc<Mutex<MockHttpReplyMode>>,
    pub(super) one_shot_modes: Arc<Mutex<VecDeque<MockHttpReplyMode>>>,
    task: JoinHandle<()>,
}

impl LoopbackHttpTrackerServer {
    pub(super) async fn spawn(initial_mode: MockHttpReplyMode) -> Self {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("loopback TCP listener binds");
        let addr = listener.local_addr().expect("listener has local_addr");
        let mode = Arc::new(Mutex::new(initial_mode));
        let one_shot_modes = Arc::new(Mutex::new(VecDeque::new()));
        let mode_task = Arc::clone(&mode);
        let one_shot_task = Arc::clone(&one_shot_modes);
        let task = tokio::spawn(async move {
            let mut req_buf = [0_u8; 4_096];
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = stream.read(&mut req_buf).await;
                let active_mode = one_shot_task
                    .lock()
                    .ok()
                    .and_then(|mut queue| queue.pop_front())
                    .unwrap_or_else(|| mode_task.lock().expect("mode lock").clone());
                match active_mode {
                    MockHttpReplyMode::Peers(peers) => {
                        let body = encode_bencode_compact_peers_body(&peers);
                        let resp = build_http_ok_response(&body);
                        let _ = stream.write_all(&resp).await;
                        let _ = stream.shutdown().await;
                    }
                    MockHttpReplyMode::RawResponse(bytes) => {
                        let _ = stream.write_all(&bytes).await;
                        let _ = stream.shutdown().await;
                    }
                    MockHttpReplyMode::DropConnection => {
                        drop(stream);
                    }
                }
            }
        });
        Self {
            addr,
            mode,
            one_shot_modes,
            task,
        }
    }

    pub(super) fn url(&self) -> String {
        format!("http://{}:{}/announce", self.addr.ip(), self.addr.port())
    }
}

impl Drop for LoopbackHttpTrackerServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Debug)]
pub(super) enum MockUdpReplyMode {
    Peers(Vec<CandidatePeerEndpoint>),
    DelayedPeers {
        yields_before_reply: usize,
        peers: Vec<CandidatePeerEndpoint>,
    },
    Silent,
    TruncatedConnect,
    TruncatedAnnounce,
    WrongConnectTxId,
    WrongAnnounceTxId,
    UnexpectedConnectAction(u32),
    UnexpectedAnnounceAction(u32),
    Bep15ErrorOnConnect,
    Bep15ErrorOnAnnounce,
    OversizedAnnounce(usize),
    MalformedPeerStride,
}

pub(super) struct LoopbackUdpTrackerServer {
    pub(super) addr: SocketAddr,
    pub(super) mode: Arc<Mutex<MockUdpReplyMode>>,
    task: JoinHandle<()>,
}

impl LoopbackUdpTrackerServer {
    pub(super) async fn spawn(initial_mode: MockUdpReplyMode) -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("loopback UDP socket binds");
        let addr = socket.local_addr().expect("socket has local_addr");
        let mode = Arc::new(Mutex::new(initial_mode));
        let mode_task = Arc::clone(&mode);
        let task = tokio::spawn(async move {
            let mut buf = [0_u8; 2_048];
            let mut active_mode_for_exchange: Option<MockUdpReplyMode> = None;
            loop {
                let Ok((len, peer_addr)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                if len < 16 {
                    continue;
                }
                let action = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                let tx_id = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
                if action == TRACKER_BEP15_ACTION_CONNECT {
                    let chosen = mode_task.lock().expect("mode lock").clone();
                    active_mode_for_exchange = Some(chosen.clone());
                    match chosen {
                        MockUdpReplyMode::Silent => continue,
                        MockUdpReplyMode::TruncatedConnect => {
                            let _ = socket.send_to(&[0_u8; 10], peer_addr).await;
                        }
                        MockUdpReplyMode::WrongConnectTxId => {
                            let mut reply = Vec::with_capacity(16);
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_CONNECT.to_be_bytes());
                            reply.extend_from_slice(&tx_id.wrapping_add(1).to_be_bytes());
                            reply.extend_from_slice(&0x1122_3344_5566_7788_u64.to_be_bytes());
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::UnexpectedConnectAction(bad_action) => {
                            let mut reply = Vec::with_capacity(16);
                            reply.extend_from_slice(&bad_action.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(&0x1122_3344_5566_7788_u64.to_be_bytes());
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::Bep15ErrorOnConnect => {
                            let mut reply = Vec::new();
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_ERROR.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(b"tracker overloaded");
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::DelayedPeers {
                            yields_before_reply,
                            ..
                        } => {
                            for _ in 0..yields_before_reply {
                                tokio::task::yield_now().await;
                            }
                            let mut reply = Vec::with_capacity(16);
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_CONNECT.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(&0x1122_3344_5566_7788_u64.to_be_bytes());
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::Peers(_)
                        | MockUdpReplyMode::TruncatedAnnounce
                        | MockUdpReplyMode::WrongAnnounceTxId
                        | MockUdpReplyMode::UnexpectedAnnounceAction(_)
                        | MockUdpReplyMode::Bep15ErrorOnAnnounce
                        | MockUdpReplyMode::OversizedAnnounce(_)
                        | MockUdpReplyMode::MalformedPeerStride => {
                            let mut reply = Vec::with_capacity(16);
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_CONNECT.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(&0x1122_3344_5566_7788_u64.to_be_bytes());
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                    }
                } else if action == TRACKER_BEP15_ACTION_ANNOUNCE {
                    let chosen = active_mode_for_exchange
                        .clone()
                        .unwrap_or_else(|| mode_task.lock().expect("mode lock").clone());
                    match chosen {
                        MockUdpReplyMode::Silent => continue,
                        MockUdpReplyMode::TruncatedAnnounce => {
                            let _ = socket.send_to(&[0_u8; 12], peer_addr).await;
                        }
                        MockUdpReplyMode::WrongAnnounceTxId => {
                            let mut reply = Vec::with_capacity(20);
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_ANNOUNCE.to_be_bytes());
                            reply.extend_from_slice(&tx_id.wrapping_add(1).to_be_bytes());
                            reply.extend_from_slice(&1_800_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::UnexpectedAnnounceAction(bad_action) => {
                            let mut reply = Vec::with_capacity(20);
                            reply.extend_from_slice(&bad_action.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(&1_800_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::Bep15ErrorOnAnnounce => {
                            let mut reply = Vec::new();
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_ERROR.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(b"announce refused");
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::OversizedAnnounce(total_bytes) => {
                            let mut reply = vec![0_u8; total_bytes];
                            reply[0..4]
                                .copy_from_slice(&TRACKER_BEP15_ACTION_ANNOUNCE.to_be_bytes());
                            reply[4..8].copy_from_slice(&tx_id.to_be_bytes());
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::MalformedPeerStride => {
                            let mut reply = Vec::with_capacity(25);
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_ANNOUNCE.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(&1_800_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            reply.extend_from_slice(&[1, 1, 1, 1, 0x1A]);
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::DelayedPeers {
                            yields_before_reply,
                            peers,
                        } => {
                            for _ in 0..yields_before_reply {
                                tokio::task::yield_now().await;
                            }
                            let mut reply = Vec::with_capacity(
                                20_usize.saturating_add(peers.len().saturating_mul(6)),
                            );
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_ANNOUNCE.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(&1_800_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            for peer in peers {
                                if let CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                                    octets,
                                    port,
                                }) = peer
                                {
                                    reply.extend_from_slice(&octets);
                                    reply.extend_from_slice(&port.to_be_bytes());
                                }
                            }
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::Peers(peers) => {
                            let mut reply = Vec::with_capacity(
                                20_usize.saturating_add(peers.len().saturating_mul(6)),
                            );
                            reply.extend_from_slice(&TRACKER_BEP15_ACTION_ANNOUNCE.to_be_bytes());
                            reply.extend_from_slice(&tx_id.to_be_bytes());
                            reply.extend_from_slice(&1_800_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            reply.extend_from_slice(&1_u32.to_be_bytes());
                            for peer in peers {
                                if let CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                                    octets,
                                    port,
                                }) = peer
                                {
                                    reply.extend_from_slice(&octets);
                                    reply.extend_from_slice(&port.to_be_bytes());
                                }
                            }
                            let _ = socket.send_to(&reply, peer_addr).await;
                        }
                        MockUdpReplyMode::TruncatedConnect
                        | MockUdpReplyMode::WrongConnectTxId
                        | MockUdpReplyMode::UnexpectedConnectAction(_)
                        | MockUdpReplyMode::Bep15ErrorOnConnect => {}
                    }
                }
            }
        });
        Self { addr, mode, task }
    }

    pub(super) fn url(&self) -> String {
        format!("udp://{}:{}/announce", self.addr.ip(), self.addr.port())
    }
}

impl Drop for LoopbackUdpTrackerServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
