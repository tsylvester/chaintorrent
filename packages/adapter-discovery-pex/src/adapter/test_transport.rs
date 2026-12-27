//! Unit tests for `TokioPexExchangeTransport` (`new` and `IPexExchangeTransport::exchange_round`).

#![allow(clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use protocol_products::swarm_locators::{CandidatePeerEndpoint, Ipv4PeerEndpoint};
use tokio::net::TcpListener;

use crate::error::{
    PexDiscoveryError, PexSocketFailureClass, PexSocketOperationKind, PexSocketTransportErrorParams,
};

use super::{
    IPexExchangeTransport, PexExchangeRoundOutput, PexExchangeRoundParams, PexExchangeRoundPayload,
    TokioPexExchangeTransport, TokioPexExchangeTransportParams, build_pex_exchange_round_params,
    build_pex_exchange_round_payload, build_tokio_pex_exchange_transport_params,
    encode_ut_pex_frame,
};

fn block_on_io<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("build current-thread tokio runtime")
        .block_on(future)
}

/// Covers: SW-02@v3, BRANCH-PEX-TOKIO-TRANSPORT-NO-SEED-PEERS
/// Contract: TokioPexExchangeTransport with zero seed peers completes with empty raw_frames and contacted_partner_count == 0 without network I/O.
/// Arrange: TokioPexExchangeTransport constructed with empty seed_peers.
/// Act: poll exchange_round on a current-thread tokio runtime.
/// Assert: resolves to Ok(PexExchangeRoundOutput { raw_frames: vec![], contacted_partner_count: 0 }).
#[test]
fn tokio_transport_with_no_seed_peers_returns_empty_round() {
    block_on_io(async {
        // Arrange
        let transport = TokioPexExchangeTransport::new(build_tokio_pex_exchange_transport_params(
            Default::default(),
        ));
        let params = build_pex_exchange_round_params(Default::default());
        let payload = build_pex_exchange_round_payload(Default::default());

        // Act
        let outcome = transport.exchange_round(params, payload).await;

        // Assert
        assert_eq!(
            outcome,
            Ok(PexExchangeRoundOutput {
                raw_frames: Vec::new(),
                contacted_partner_count: 0,
            })
        );
    });
} // tokio_transport_with_no_seed_peers_returns_empty_round

/// Covers: SW-02@v3, XA-04@v4, BRANCH-PEX-TOKIO-TRANSPORT-SOCKET-IO-ERROR
/// Contract: TokioPexExchangeTransport confines OS socket errors behind PexDiscoveryError::socket_transport without leaking std::io::Error.
/// Arrange: a closed loopback port bound and dropped so connect returns ConnectionRefused.
/// Act: invoke exchange_round against the closed loopback port on a current-thread tokio runtime.
/// Assert: resolves to Err(PexDiscoveryError::socket_transport) with Connect and ConnectionRefusedOrReset.
#[test]
fn tokio_transport_maps_socket_io_error_to_closed_pex_error() {
    block_on_io(async {
        // Arrange
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind ephemeral loopback port");
        let closed_addr = listener.local_addr().expect("local addr");
        drop(listener);
        let transport = TokioPexExchangeTransport::new(TokioPexExchangeTransportParams {
            seed_peers: vec![closed_addr],
        });
        let params = build_pex_exchange_round_params(Default::default());
        let payload = build_pex_exchange_round_payload(Default::default());

        // Act
        let outcome = transport.exchange_round(params, payload).await;

        // Assert
        assert_eq!(
            outcome,
            Err(PexDiscoveryError::socket_transport(
                PexSocketTransportErrorParams {
                    operation: PexSocketOperationKind::Connect,
                    failure_class: PexSocketFailureClass::ConnectionRefusedOrReset,
                }
            ))
        );
    });
} // tokio_transport_maps_socket_io_error_to_closed_pex_error

/// Covers: SW-02@v3, BRANCH-PEX-TOKIO-TRANSPORT-OBSERVED-FRAMES
/// Contract: TokioPexExchangeTransport exchanges bounded BEP-11 ut_pex frames with a local loopback partner socket and returns raw_frames and contacted_partner_count.
/// Arrange: an ephemeral loopback TcpListener that reads the 20-byte btih and replies with one valid ut_pex frame.
/// Act: invoke TokioPexExchangeTransport::exchange_round concurrently with the loopback responder.
/// Assert: resolves to Ok(PexExchangeRoundOutput) containing the exact wire frame and contacted_partner_count == 1.
#[test]
fn tokio_transport_observes_frames_from_loopback_partner() {
    block_on_io(async {
        // Arrange
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind loopback listener");
        let peer_addr = listener.local_addr().expect("listener addr");
        let expected_frame =
            encode_ut_pex_frame(&[CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [198, 51, 100, 77],
                port: 6_881,
            })]);
        let responder_frame = expected_frame.clone();
        let transport = TokioPexExchangeTransport::new(TokioPexExchangeTransportParams {
            seed_peers: vec![peer_addr],
        });
        let params = PexExchangeRoundParams {
            max_peer_fan_out: 4,
            max_pex_message_bytes: 1_024,
            round_index: 0,
            remaining_deadline_millis: 5_000,
        };
        let payload = PexExchangeRoundPayload {
            btih: [0x42_u8; 20],
        };

        // Act
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept client");
            let mut req_buf = [0_u8; 20];
            let mut read_total = 0_usize;
            while read_total < req_buf.len() {
                stream.readable().await.expect("stream readable");
                match stream.try_read(&mut req_buf[read_total..]) {
                    Ok(0) => break,
                    Ok(n) => read_total = read_total.saturating_add(n),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => panic!("unexpected read error: {err}"),
                }
            }
            let mut written = 0_usize;
            while written < responder_frame.len() {
                stream.writable().await.expect("stream writable");
                match stream.try_write(&responder_frame[written..]) {
                    Ok(n) => written = written.saturating_add(n),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => panic!("unexpected write error: {err}"),
                }
            }
            drop(stream);
        });
        let outcome = transport.exchange_round(params, payload).await;
        server.await.expect("server task completed");

        // Assert
        assert_eq!(
            outcome,
            Ok(PexExchangeRoundOutput {
                raw_frames: vec![expected_frame],
                contacted_partner_count: 1,
            })
        );
    });
} // tokio_transport_observes_frames_from_loopback_partner
