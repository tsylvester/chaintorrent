//! Unit tests covering `IDiscoveryPort::invoke` bootstrap exhaustion, fan-out capping,
//! operational call deadlines, retry-backoff exhaustion, all four KRPC protocol refusals,
//! and BEP 5 / BEP 32 candidate-batch success paths.

#![allow(clippy::expect_used)]

use clock_port::port_substitute::ClockSubstituteServiceState;
use discovery_port::declaration::{DiscoveryIdentifier, DiscoveryMemberOutputForm};
use discovery_port::port::IDiscoveryPort;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, DecodeCandidatePeerParams, DiscoverySourceId,
    IPV6_OCTET_LENGTH, Ipv4PeerEndpoint, Ipv6PeerEndpoint, SwarmCodecKind,
};

use crate::error::{
    DhtBootstrapUnreachableErrorParams, DhtCallDeadlineExpiredErrorParams, DhtDiscoveryError,
    DhtKrpcProtocolRefusalErrorParams, DhtKrpcRefusalReason, DhtRetryBudgetExhaustedErrorParams,
};
use crate::settings::{DhtDiscoverySettingField, DhtDiscoverySettingsOverrides, DhtUdpBindScope};

use super::test::{
    LoopbackKrpcServer, MockKrpcReplyMode, arm_adapter_telemetry, assert_zero_measured_durations,
    block_on_current_thread, build_bt_v1_query, build_dht_port_params, build_fresh_payload,
    build_merkle_native_query, loopback_only_settings_overrides,
};
use super::test_invoke_and_krpc::build_loopback_adapter;

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-BOOTSTRAP-UNREACHABLE, BRANCH-INVOKE-CALL-DEADLINE-EXPIRED, BRANCH-INVOKE-RETRY-BUDGET-EXHAUSTED
/// Contract: invoke caps bootstrap fan-out with bound_reached(query_fan_out), returns BootstrapUnreachable on remote KRPC errors, returns CallDeadlineExpired with deadline_elapsed(call_deadline_millis), and returns RetryBudgetExhausted with retry_backoff events.
/// Arrange: remote-error and silent LoopbackKrpcServer responders paired with LoopbackOnly adapters configured for fan-out capping, auto-stepping deadline expiry, 0-retry exhaustion, and 2-retry backoff exhaustion.
/// Act: invoke each adapter under armed telemetry_capture::capture.
/// Assert: each error equals its expected whole outer DiscoveryError and downcast DhtDiscoveryError, fan-out limits queries sent to 1 server, 0-retry awaits 0 ms while 2-retry awaits 150 ms, required setting-named telemetry events fire, and zero measured durations appear.
#[test]
fn invoke_handles_bootstrap_unreachable_fan_out_cap_deadline_and_retry_exhaustion() {
    block_on_current_thread(async {
        // Arrange
        let err_server_1 = LoopbackKrpcServer::spawn(MockKrpcReplyMode::RemoteError).await;
        let err_server_2 = LoopbackKrpcServer::spawn(MockKrpcReplyMode::RemoteError).await;
        let (unreachable_adapter, _) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                query_fan_out: Some(1),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
            vec![err_server_1.addr, err_server_2.addr],
            0,
            ClockSubstituteServiceState::Operational,
        );
        let unreachable_deadline = unreachable_adapter.declaration().call_deadline_millis();
        let (_, query) = build_bt_v1_query(0x51, 0x52, SwarmCodecKind::FieldFrame);
        let params = build_dht_port_params(SwarmCodecKind::FieldFrame, 16);

        let silent_server = LoopbackKrpcServer::spawn(MockKrpcReplyMode::Silent).await;
        let (deadline_adapter, _) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                call_deadline_millis: Some(100),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
            vec![silent_server.addr],
            150,
            ClockSubstituteServiceState::Operational,
        );
        let (zero_retry_adapter, zero_retry_clock_sub) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                call_deadline_millis: Some(10_000),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
            vec![silent_server.addr],
            0,
            ClockSubstituteServiceState::Operational,
        );
        let (retry_adapter, retry_clock_sub) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                call_deadline_millis: Some(10_000),
                retry_initial_backoff_millis: Some(50),
                retry_backoff_ceiling_millis: Some(500),
                max_retry_attempts: Some(2),
                ..Default::default()
            },
            vec![silent_server.addr],
            0,
            ClockSubstituteServiceState::Operational,
        );

        // Act
        let guard_unreach = arm_adapter_telemetry(32);
        let unreach_err = unreachable_adapter
            .invoke(params.clone(), build_fresh_payload(query.clone()))
            .await
            .expect_err("all bootstraps returned KRPC error");
        let cap_unreach = guard_unreach.finish();

        let guard_deadline = arm_adapter_telemetry(32);
        let deadline_err = deadline_adapter
            .invoke(params.clone(), build_fresh_payload(query.clone()))
            .await
            .expect_err("deadline expired");
        let cap_deadline = guard_deadline.finish();

        let zero_retry_err = zero_retry_adapter
            .invoke(params.clone(), build_fresh_payload(query.clone()))
            .await
            .expect_err("0-retry budget exhausted");

        let guard_retry = arm_adapter_telemetry(64);
        let retry_err = retry_adapter
            .invoke(params, build_fresh_payload(query))
            .await
            .expect_err("retry budget exhausted");
        let cap_retry = guard_retry.finish();

        // Assert
        assert_eq!(err_server_1.received_query_count(), 1);
        assert_eq!(err_server_2.received_query_count(), 0);
        let expected_unreach_dht =
            DhtDiscoveryError::from_bootstrap_unreachable(DhtBootstrapUnreachableErrorParams {
                attempted_bootstrap_nodes: 1,
                deadline_millis: unreachable_deadline,
            });
        assert_eq!(
            unreach_err.downcast_member_source::<DhtDiscoveryError>(),
            Some(&expected_unreach_dht)
        );
        assert_eq!(unreach_err, expected_unreach_dht.into_discovery_error());
        assert!(cap_unreach.events.iter().any(|ev| {
            ev.field("event") == Some("bound_reached")
                && ev.field("bound_field") == Some(DhtDiscoverySettingField::QueryFanOut.name())
        }));
        assert_zero_measured_durations(&cap_unreach);

        let expected_deadline_dht =
            DhtDiscoveryError::from_call_deadline_expired(DhtCallDeadlineExpiredErrorParams {
                deadline_millis: 100,
                attempts_completed: 0,
            });
        assert_eq!(
            deadline_err.downcast_member_source::<DhtDiscoveryError>(),
            Some(&expected_deadline_dht)
        );
        assert_eq!(deadline_err, expected_deadline_dht.into_discovery_error());
        assert!(cap_deadline.events.iter().any(|ev| {
            ev.field("event") == Some("deadline_elapsed")
                && ev.field("setting_field")
                    == Some(DhtDiscoverySettingField::CallDeadlineMillis.name())
        }));
        assert_zero_measured_durations(&cap_deadline);

        let expected_zero_retry_dht =
            DhtDiscoveryError::from_retry_budget_exhausted(DhtRetryBudgetExhaustedErrorParams {
                max_retry_attempts: 0,
                deadline_millis: 10_000,
            });
        assert_eq!(
            zero_retry_err.downcast_member_source::<DhtDiscoveryError>(),
            Some(&expected_zero_retry_dht)
        );
        assert_eq!(
            zero_retry_err,
            expected_zero_retry_dht.into_discovery_error()
        );
        assert_eq!(
            zero_retry_clock_sub
                .snapshot()
                .accumulated_retry_wait_millis,
            0
        );

        let expected_retry_dht =
            DhtDiscoveryError::from_retry_budget_exhausted(DhtRetryBudgetExhaustedErrorParams {
                max_retry_attempts: 2,
                deadline_millis: 10_000,
            });
        assert_eq!(
            retry_err.downcast_member_source::<DhtDiscoveryError>(),
            Some(&expected_retry_dht)
        );
        assert_eq!(retry_err, expected_retry_dht.into_discovery_error());
        assert_eq!(
            retry_clock_sub.snapshot().accumulated_retry_wait_millis,
            150
        );
        let retry_events: Vec<_> = cap_retry
            .events
            .iter()
            .filter(|ev| ev.field("event") == Some("retry_backoff"))
            .collect();
        assert_eq!(retry_events.len(), 2);
        assert_eq!(
            retry_events[0].field("retry_initial_backoff_millis_field"),
            Some(DhtDiscoverySettingField::RetryInitialBackoffMillis.name())
        );
        assert_eq!(
            retry_events[0].field("retry_backoff_ceiling_millis_field"),
            Some(DhtDiscoverySettingField::RetryBackoffCeilingMillis.name())
        );
        assert_eq!(
            retry_events[0].field("max_retry_attempts_field"),
            Some(DhtDiscoverySettingField::MaxRetryAttempts.name())
        );
        assert_zero_measured_durations(&cap_retry);
    });
} // invoke_handles_bootstrap_unreachable_fan_out_cap_deadline_and_retry_exhaustion

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-KRPC-PROTOCOL-REFUSAL
/// Contract: IDiscoveryPort::invoke classifies OversizedDatagram, MalformedBencode, UnexpectedTransactionId, and InvalidCompactPeerPayload as ValueRefusal KrpcProtocolRefusal without retaining raw bytes.
/// Arrange: four LoopbackKrpcServer responders scripted for oversized (600-byte vs 512-byte limit), malformed bencode, wrong transaction ID, and invalid compact-peer payload replies.
/// Act: invoke a LoopbackOnly adapter against each responder under armed telemetry_capture::capture.
/// Assert: each error equals its expected whole outer DiscoveryError and downcast DhtDiscoveryError(KrpcProtocolRefusal), omits raw malformed payload text from Display, and emits zero measured durations.
#[test]
fn invoke_rejects_all_four_krpc_protocol_refusal_reasons() {
    block_on_current_thread(async {
        // Arrange
        let cases = [
            (
                MockKrpcReplyMode::OversizedDatagram(600),
                DhtKrpcRefusalReason::OversizedDatagram,
                513_usize,
            ),
            (
                MockKrpcReplyMode::MalformedBencode,
                DhtKrpcRefusalReason::MalformedBencode,
                b"not-valid-bencode".len(),
            ),
            (
                MockKrpcReplyMode::WrongTransactionId,
                DhtKrpcRefusalReason::UnexpectedTransactionId,
                47_usize,
            ),
            (
                MockKrpcReplyMode::InvalidCompactPeerPayload,
                DhtKrpcRefusalReason::InvalidCompactPeerPayload,
                64_usize,
            ),
        ];
        let (_, query) = build_bt_v1_query(0x61, 0x62, SwarmCodecKind::FieldFrame);
        let params = build_dht_port_params(SwarmCodecKind::FieldFrame, 16);

        for (mode, expected_reason, expected_len) in cases {
            let server = LoopbackKrpcServer::spawn(mode).await;
            let (adapter, _) = build_loopback_adapter(
                DhtDiscoverySettingsOverrides {
                    udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                    max_udp_datagram_bytes: Some(512),
                    max_retry_attempts: Some(0),
                    ..Default::default()
                },
                vec![server.addr],
                0,
                ClockSubstituteServiceState::Operational,
            );

            // Act
            let guard = arm_adapter_telemetry(16);
            let err = adapter
                .invoke(params.clone(), build_fresh_payload(query.clone()))
                .await
                .expect_err("malformed KRPC refused");
            let captured = guard.finish();

            // Assert
            let expected_dht_err =
                DhtDiscoveryError::from_krpc_protocol_refusal(DhtKrpcProtocolRefusalErrorParams {
                    reason: expected_reason,
                    datagram_byte_length: expected_len,
                });
            let dht_err = err
                .downcast_member_source::<DhtDiscoveryError>()
                .expect("downcasts to DhtDiscoveryError");
            assert_eq!(dht_err, &expected_dht_err);
            assert_eq!(err, expected_dht_err.into_discovery_error());
            assert!(!dht_err.to_string().contains("not-valid-bencode"));
            assert_zero_measured_durations(&captured);
        }
    });
} // invoke_rejects_all_four_krpc_protocol_refusal_reasons

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: IDiscoveryPort::invoke emits ObservedUnfiltered CandidatePeerProduct batches for empty swarms, IPv4/IPv6 compact peers, and MerkleStreamNative locators, truncating at effective_limit with bound_reached(max_candidates_per_query).
/// Arrange: a LoopbackKrpcServer initially returning two IPv4 peers and one IPv6 peer, paired with a LoopbackOnly DhtDiscoveryAdapter, MerkleStreamNative + EvmAbi query, and BitTorrentV1 queries.
/// Act: invoke with effective_limit = 2 over MerkleStreamNative, then with empty-swarm replies, then with an IPv6-only reply under armed telemetry_capture::capture.
/// Assert: truncated batch emits ObservedUnfiltered EvmAbi candidates attributed to Dht with bound_reached(max_candidates_per_query) and outcome = ok, empty swarm returns 0 candidates, IPv6 peer decodes verbatim, and zero measured durations appear.
#[test]
fn invoke_returns_observed_unfiltered_candidates_across_v4_v6_merkle_native_and_truncates_at_limit()
{
    block_on_current_thread(async {
        // Arrange
        let ep_v4_1 = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        });
        let ep_v4_2 = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [8, 8, 8, 8],
            port: 6_882,
        });
        let mut v6_octets = [0_u8; IPV6_OCTET_LENGTH];
        v6_octets[0] = 0x26;
        v6_octets[1] = 0x06;
        v6_octets[15] = 0x01;
        let ep_v6 = CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
            octets: v6_octets,
            port: 6_883,
        });

        let server = LoopbackKrpcServer::spawn(MockKrpcReplyMode::Peers(vec![
            ep_v4_1.clone(),
            ep_v4_2,
            ep_v6.clone(),
        ]))
        .await;
        let (adapter, _) = build_loopback_adapter(
            loopback_only_settings_overrides(),
            vec![server.addr],
            0,
            ClockSubstituteServiceState::Operational,
        );
        let (expected_root, native_query) = build_merkle_native_query(0x77, SwarmCodecKind::EvmAbi);
        let (_, bt_query) = build_bt_v1_query(0x88, 0x89, SwarmCodecKind::FieldFrame);
        let (_, bt_query_v6) = build_bt_v1_query(0x91, 0x92, SwarmCodecKind::FieldFrame);

        // Act
        let guard = arm_adapter_telemetry(32);
        let batch = adapter
            .invoke(
                build_dht_port_params(SwarmCodecKind::EvmAbi, 2),
                build_fresh_payload(native_query),
            )
            .await
            .expect("MerkleStreamNative DHT lookup succeeds");
        let captured = guard.finish();

        server.set_mode(MockKrpcReplyMode::Peers(Vec::new()));
        let empty_batch = adapter
            .invoke(
                build_dht_port_params(SwarmCodecKind::FieldFrame, 16),
                build_fresh_payload(bt_query),
            )
            .await
            .expect("empty swarm returns Ok with 0 candidates");

        server.set_mode(MockKrpcReplyMode::Peers(vec![ep_v6.clone()]));
        let v6_batch = adapter
            .invoke(
                build_dht_port_params(SwarmCodecKind::FieldFrame, 16),
                build_fresh_payload(bt_query_v6),
            )
            .await
            .expect("IPv6 compact peer succeeds");

        // Assert
        assert_eq!(
            batch.output_form(),
            DiscoveryMemberOutputForm::ObservedUnfiltered {
                source: DiscoveryIdentifier::Dht,
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            }
        );
        assert_eq!(batch.candidates().len(), 2);
        let first_decoded = batch.candidates()[0]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: CandidatePeerForm::ObservedUnfiltered {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            })
            .expect("candidate decodes");
        assert_eq!(first_decoded.view.source_id, DiscoverySourceId::Dht);
        assert_eq!(first_decoded.view.object_root, expected_root);
        assert_eq!(first_decoded.view.endpoint, ep_v4_1);
        assert!(captured.events.iter().any(|ev| {
            ev.field("event") == Some("bound_reached")
                && ev.field("bound_field")
                    == Some(DhtDiscoverySettingField::MaxCandidatesPerQuery.name())
        }));
        assert!(captured.events.iter().any(|ev| {
            ev.field("outcome") == Some("ok") && ev.field("candidate_count") == Some("2")
        }));
        assert_zero_measured_durations(&captured);
        assert!(empty_batch.candidates().is_empty());
        assert_eq!(v6_batch.candidates().len(), 1);
        let v6_decoded = v6_batch.candidates()[0]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: CandidatePeerForm::ObservedUnfiltered {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            })
            .expect("IPv6 candidate decodes");
        assert_eq!(v6_decoded.view.endpoint, ep_v6);
    });
} // invoke_returns_observed_unfiltered_candidates_across_v4_v6_merkle_native_and_truncates_at_limit

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: IDiscoveryPort::invoke with 0 retries waits past 16 non-blocking WouldBlock polls when a loopback KRPC responder yields 64 times before replying, reproducing and preventing the macOS XNU netisr delivery race.
/// Arrange: a LoopbackKrpcServer scripted with DelayedPeers { yield_count: 64, endpoints: [1.1.1.1:6881] } paired with a 0-retry LoopbackOnly DhtDiscoveryAdapter and a BitTorrentV1 FieldFrame query.
/// Act: invoke the adapter once under armed telemetry_capture::capture.
/// Assert: invoke succeeds on attempt 1, decodes the exact expected IPv4 candidate attributed to Dht for the query root, emits outcome = ok, and records zero measured durations.
#[test]
fn invoke_zero_retry_succeeds_against_delayed_loopback_krpc_reply_past_old_poll_cap() {
    block_on_current_thread(async {
        // Arrange
        let expected_ep = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        });
        let server = LoopbackKrpcServer::spawn(MockKrpcReplyMode::DelayedPeers {
            yield_count: 64,
            endpoints: vec![expected_ep.clone()],
        })
        .await;
        let (adapter, _) = build_loopback_adapter(
            DhtDiscoverySettingsOverrides {
                udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
                max_retry_attempts: Some(0),
                ..Default::default()
            },
            vec![server.addr],
            0,
            ClockSubstituteServiceState::Operational,
        );
        let (expected_root, query) = build_bt_v1_query(0xA1, 0xA2, SwarmCodecKind::FieldFrame);
        let params = build_dht_port_params(SwarmCodecKind::FieldFrame, 16);

        // Act
        let guard = arm_adapter_telemetry(32);
        let batch = adapter
            .invoke(params, build_fresh_payload(query))
            .await
            .expect("0-retry DHT lookup succeeds despite 64-yield delayed loopback reply");
        let captured = guard.finish();

        // Assert
        assert_eq!(server.received_query_count(), 1);
        assert_eq!(batch.candidates().len(), 1);
        let decoded = batch.candidates()[0]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: CandidatePeerForm::ObservedUnfiltered {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
            })
            .expect("delayed candidate decodes");
        assert_eq!(decoded.view.source_id, DiscoverySourceId::Dht);
        assert_eq!(decoded.view.object_root, expected_root);
        assert_eq!(decoded.view.endpoint, expected_ep);
        assert!(captured.events.iter().any(|ev| {
            ev.field("outcome") == Some("ok") && ev.field("candidate_count") == Some("1")
        }));
        assert_zero_measured_durations(&captured);
    });
} // invoke_zero_retry_succeeds_against_delayed_loopback_krpc_reply_past_old_poll_cap
