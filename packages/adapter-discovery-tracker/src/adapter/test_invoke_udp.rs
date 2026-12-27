//! Unit tests for `IDiscoveryPort::invoke` on [`TrackerDiscoveryAdapter`] over BEP-15
//! binary UDP trackers covering connect/announce success, protocol response refusals,
//! retry backoff exhaustion, and sibling endpoint fallback
//! (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use clock_port::port_substitute::ClockSubstituteServiceState;
use discovery_port::error::DiscoveryDisposition;
use discovery_port::port::IDiscoveryPort;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, DecodeCandidatePeerParams, DiscoverySourceId,
    Ipv4PeerEndpoint, SwarmCodecKind,
};

use crate::error::{
    TrackerDiscoveryError, TrackerProtocolRefusalReason, TrackerProtocolResponseErrorParams,
    TrackerProtocolScheme, TrackerSocketStage, TrackerSocketTransportErrorParams,
};
use crate::settings::{
    TrackerDiscoverySettingsOverrides, TrackerEndpointUrl, build_tracker_discovery_settings,
};

use super::test::{
    arm_adapter_telemetry, assert_zero_measured_durations, block_on_current_thread,
    build_bt_v1_query, build_clock_for_settings, build_fresh_payload, build_tracker_port_params,
    build_tracker_settings_for_urls,
};
use super::test_servers::{
    LoopbackHttpTrackerServer, LoopbackUdpTrackerServer, MockHttpReplyMode, MockUdpReplyMode,
};
use super::{TrackerDiscoveryAdapterOverrides, build_tracker_discovery_adapter};

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: BEP-15 UDP connect+announce exchange succeeds over loopback UDP, decodes compact IPv4 peers into ObservedUnfiltered CandidatePeerProducts, and emits secret-free outcome = "ok" telemetry with zero measured durations.
/// Boundary: IDiscoveryPort::invoke over loopback UDP BEP-15 tracker responder.
/// Mocked: LoopbackUdpTrackerServer and ClockPortSubstitute.
/// Arrange: loopback UDP tracker returning 2 IPv4 peers and a 0-retry TrackerDiscoveryAdapter.
/// Act: invoke IDiscoveryPort::invoke under armed telemetry_capture::capture.
/// Assert: batch contains 2 ObservedUnfiltered peers attributed to DiscoverySourceId::Tracker and expected_object_root, and telemetry records outcome = "ok" with zero measured durations.
#[test]
fn invoke_udp_bep15_succeeds_and_decodes_compact_peers() {
    block_on_current_thread(async {
        // Arrange
        let peer_a = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        });
        let peer_b = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [9, 9, 9, 9],
            port: 51_413,
        });
        let server = LoopbackUdpTrackerServer::spawn(MockUdpReplyMode::Peers(vec![
            peer_a.clone(),
            peer_b.clone(),
        ]))
        .await;
        let settings = build_tracker_settings_for_urls(vec![server.url()], 0);
        let (clock_deps, _) =
            build_clock_for_settings(&settings, 0, ClockSubstituteServiceState::Operational);
        let adapter = build_tracker_discovery_adapter(
            clock_deps,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(settings),
                clock_identifier: None,
            },
        );
        let (object_root, query) = build_bt_v1_query(0x51, 0x52, SwarmCodecKind::EvmAbi);
        let params = build_tracker_port_params(16, SwarmCodecKind::EvmAbi);

        // Act
        let guard = arm_adapter_telemetry(64);
        let batch = adapter
            .invoke(params, build_fresh_payload(query))
            .await
            .expect("UDP BEP-15 announce succeeds");
        let captured = guard.finish();

        // Assert
        assert_eq!(batch.candidates().len(), 2);
        let expected_form = CandidatePeerForm::ObservedUnfiltered {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        };
        let decoded_0 = batch.candidates()[0]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: expected_form,
            })
            .expect("decode peer 0");
        let decoded_1 = batch.candidates()[1]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: expected_form,
            })
            .expect("decode peer 1");
        assert_eq!(decoded_0.view.source_id, DiscoverySourceId::Tracker);
        assert_eq!(decoded_0.view.object_root, object_root);
        assert_eq!(decoded_0.view.endpoint, peer_a);
        assert_eq!(decoded_1.view.endpoint, peer_b);
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok"))
        );
        assert_zero_measured_durations(&captured);
    });
} // invoke_udp_bep15_succeeds_and_decodes_compact_peers

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-PROTOCOL-RESPONSE-REFUSED
/// Contract: BEP-15 UDP tracker responses violating frame length, transaction ID, action code, error action, datagram size ceiling, or compact peer stride are refused with exact TrackerDiscoveryError::protocol_response values.
/// Boundary: IDiscoveryPort::invoke BEP-15 UDP protocol validation boundary.
/// Mocked: LoopbackUdpTrackerServer and ClockPortSubstitute.
/// Arrange: loopback UDP tracker with max_udp_datagram_bytes = 512 scripted across all 7 BEP-15 violation modes.
/// Act: invoke IDiscoveryPort::invoke for each BEP-15 violation mode.
/// Assert: each fails with ValueRefusal DiscoveryError downcasting to the exact expected TrackerDiscoveryError::protocol_response.
#[test]
fn invoke_udp_bep15_refuses_all_protocol_violations() {
    block_on_current_thread(async {
        // Arrange
        let server = LoopbackUdpTrackerServer::spawn(MockUdpReplyMode::Silent).await;
        let settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
            tracker_urls: Some(vec![
                TrackerEndpointUrl::try_from_url(&server.url(), 0).expect("url"),
            ]),
            max_udp_datagram_bytes: Some(512),
            max_retry_attempts: Some(0),
            ..Default::default()
        });
        let (clock_deps, _) =
            build_clock_for_settings(&settings, 0, ClockSubstituteServiceState::Operational);
        let adapter = build_tracker_discovery_adapter(
            clock_deps,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(settings),
                clock_identifier: None,
            },
        );
        let (_, query) = build_bt_v1_query(0x61, 0x62, SwarmCodecKind::FieldFrame);
        let params = build_tracker_port_params(16, SwarmCodecKind::FieldFrame);

        let cases = vec![
            (
                MockUdpReplyMode::TruncatedConnect,
                TrackerProtocolRefusalReason::TruncatedFrame,
            ),
            (
                MockUdpReplyMode::TruncatedAnnounce,
                TrackerProtocolRefusalReason::TruncatedFrame,
            ),
            (
                MockUdpReplyMode::WrongConnectTxId,
                TrackerProtocolRefusalReason::TransactionIdMismatch,
            ),
            (
                MockUdpReplyMode::WrongAnnounceTxId,
                TrackerProtocolRefusalReason::TransactionIdMismatch,
            ),
            (
                MockUdpReplyMode::UnexpectedConnectAction(99),
                TrackerProtocolRefusalReason::UnexpectedAction,
            ),
            (
                MockUdpReplyMode::UnexpectedAnnounceAction(99),
                TrackerProtocolRefusalReason::UnexpectedAction,
            ),
            (
                MockUdpReplyMode::Bep15ErrorOnConnect,
                TrackerProtocolRefusalReason::TrackerFailureReason,
            ),
            (
                MockUdpReplyMode::Bep15ErrorOnAnnounce,
                TrackerProtocolRefusalReason::TrackerFailureReason,
            ),
            (
                MockUdpReplyMode::OversizedAnnounce(600),
                TrackerProtocolRefusalReason::OversizedResponse,
            ),
            (
                MockUdpReplyMode::MalformedPeerStride,
                TrackerProtocolRefusalReason::MalformedPeerList,
            ),
        ];

        // Act & Assert
        for (mode, expected_reason) in cases {
            *server.mode.lock().expect("mode lock") = mode;
            let err = adapter
                .invoke(params.clone(), build_fresh_payload(query.clone()))
                .await
                .expect_err("UDP protocol violation must fail");
            assert_eq!(err.disposition(), DiscoveryDisposition::ValueRefusal);
            let inner = err
                .downcast_member_source::<TrackerDiscoveryError>()
                .expect("downcasts to TrackerDiscoveryError");
            assert_eq!(
                inner,
                &TrackerDiscoveryError::protocol_response(TrackerProtocolResponseErrorParams {
                    scheme: TrackerProtocolScheme::Udp,
                    reason: expected_reason,
                    endpoint_index: 0,
                    status_code: None,
                })
            );
        }
    });
} // invoke_udp_bep15_refuses_all_protocol_violations

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SOCKET-TRANSPORT-OR-RETRY-EXHAUSTED, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: a silent UDP tracker exhausts retries via wait_clock_retry and fails with SocketTransport(Udp, Receive, 0), whereas fanning out across a failing UDP endpoint and a healthy HTTP sibling returns the healthy sibling's peers.
/// Boundary: IDiscoveryPort::invoke multi-endpoint fan-out and UDP retry-backoff boundary.
/// Mocked: silent LoopbackUdpTrackerServer, healthy LoopbackHttpTrackerServer, and ClockPortSubstitute.
/// Arrange: silent UDP server with 1-retry adapter, then a 2-endpoint adapter (silent UDP + healthy HTTP) with announce_fan_out = 2.
/// Act: invoke IDiscoveryPort::invoke on both adapters.
/// Assert: silent UDP fails with SocketTransport(Udp, Receive, 0) after 1 retry wait; mixed fan-out succeeds with the HTTP sibling's peer.
#[test]
fn invoke_udp_silent_exhausts_retries_and_fanout_succeeds_on_healthy_sibling() {
    block_on_current_thread(async {
        // Arrange 1: silent UDP with 1 retry
        let silent_udp = LoopbackUdpTrackerServer::spawn(MockUdpReplyMode::Silent).await;
        let retry_settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
            tracker_urls: Some(vec![
                TrackerEndpointUrl::try_from_url(&silent_udp.url(), 0).expect("udp url"),
            ]),
            retry_initial_backoff_millis: Some(100),
            retry_backoff_ceiling_millis: Some(500),
            max_retry_attempts: Some(1),
            ..Default::default()
        });
        let (clock_deps, clock_sub) =
            build_clock_for_settings(&retry_settings, 0, ClockSubstituteServiceState::Operational);
        let udp_adapter = build_tracker_discovery_adapter(
            clock_deps,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(retry_settings),
                clock_identifier: None,
            },
        );
        let (_, query) = build_bt_v1_query(0x71, 0x72, SwarmCodecKind::FieldFrame);
        let params = build_tracker_port_params(16, SwarmCodecKind::FieldFrame);

        // Act 1
        let err = udp_adapter
            .invoke(params.clone(), build_fresh_payload(query.clone()))
            .await
            .expect_err("silent UDP exhausts retries");

        // Assert 1
        assert_eq!(err.disposition(), DiscoveryDisposition::PreEffectFailure);
        let inner = err
            .downcast_member_source::<TrackerDiscoveryError>()
            .expect("downcasts to TrackerDiscoveryError");
        assert_eq!(
            inner,
            &TrackerDiscoveryError::socket_transport(TrackerSocketTransportErrorParams {
                scheme: TrackerProtocolScheme::Udp,
                stage: TrackerSocketStage::Receive,
                endpoint_index: 0,
            })
        );
        assert_eq!(clock_sub.snapshot().accumulated_retry_wait_millis, 100);

        // Arrange 2: fan-out across silent UDP (index 0) and healthy HTTP (index 1)
        let healthy_peer = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        });
        let healthy_http =
            LoopbackHttpTrackerServer::spawn(MockHttpReplyMode::Peers(vec![healthy_peer])).await;
        let fanout_settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
            tracker_urls: Some(vec![
                TrackerEndpointUrl::try_from_url(&silent_udp.url(), 0).expect("udp url"),
                TrackerEndpointUrl::try_from_url(&healthy_http.url(), 1).expect("http url"),
            ]),
            announce_fan_out: Some(2),
            max_retry_attempts: Some(0),
            ..Default::default()
        });
        let (fanout_clock, _) = build_clock_for_settings(
            &fanout_settings,
            0,
            ClockSubstituteServiceState::Operational,
        );
        let fanout_adapter = build_tracker_discovery_adapter(
            fanout_clock,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(fanout_settings),
                clock_identifier: None,
            },
        );

        // Act 2
        let batch = fanout_adapter
            .invoke(params, build_fresh_payload(query))
            .await
            .expect("healthy sibling succeeds when endpoint 0 fails");

        // Assert 2
        assert_eq!(batch.candidates().len(), 1);
    });
} // invoke_udp_silent_exhausts_retries_and_fanout_succeeds_on_healthy_sibling

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: BEP-15 UDP connect+announce succeeds without retries when the loopback responder yields 64 times before replying, absorbing delayed kernel loopback UDP delivery without tripping stationary-clock poll exhaustion.
/// Boundary: IDiscoveryPort::invoke over delayed loopback UDP BEP-15 tracker responder.
/// Mocked: LoopbackUdpTrackerServer in DelayedPeers mode (64 yields) and ClockPortSubstitute.
/// Arrange: loopback UDP tracker yielding 64 times before connect and announce replies with 1 IPv4 peer, and a 0-retry TrackerDiscoveryAdapter.
/// Act: invoke IDiscoveryPort::invoke on the 0-retry adapter.
/// Assert: batch contains the expected ObservedUnfiltered peer attributed to DiscoverySourceId::Tracker and expected_object_root.
#[test]
fn invoke_udp_bep15_succeeds_after_delayed_loopback_yields() {
    block_on_current_thread(async {
        // Arrange
        let expected_peer = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        });
        let server = LoopbackUdpTrackerServer::spawn(MockUdpReplyMode::DelayedPeers {
            yields_before_reply: 64,
            peers: vec![expected_peer.clone()],
        })
        .await;
        let settings = build_tracker_settings_for_urls(vec![server.url()], 0);
        let (clock_deps, _) =
            build_clock_for_settings(&settings, 0, ClockSubstituteServiceState::Operational);
        let adapter = build_tracker_discovery_adapter(
            clock_deps,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(settings),
                clock_identifier: None,
            },
        );
        let (object_root, query) = build_bt_v1_query(0x81, 0x82, SwarmCodecKind::EvmAbi);
        let params = build_tracker_port_params(16, SwarmCodecKind::EvmAbi);

        // Act
        let batch = adapter
            .invoke(params, build_fresh_payload(query))
            .await
            .expect("UDP BEP-15 announce succeeds after 64 responder yields");

        // Assert
        assert_eq!(batch.candidates().len(), 1);
        let decoded = batch.candidates()[0]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: CandidatePeerForm::ObservedUnfiltered {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            })
            .expect("decode delayed UDP peer");
        assert_eq!(decoded.view.source_id, DiscoverySourceId::Tracker);
        assert_eq!(decoded.view.object_root, object_root);
        assert_eq!(decoded.view.endpoint, expected_peer);
    });
} // invoke_udp_bep15_succeeds_after_delayed_loopback_yields
