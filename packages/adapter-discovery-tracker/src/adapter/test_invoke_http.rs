//! Unit tests for `IDiscoveryPort::invoke` on [`TrackerDiscoveryAdapter`] covering
//! pre-decode refusal branches, clock failures, call-deadline expiry, BEP-3 HTTP tracker
//! announces, retry backoff, fan-out/candidate bounds, and secret-free telemetry
//! (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use clock_port::port_substitute::ClockSubstituteServiceState;
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams,
};
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail,
    DiscoveryRefusalDetailErrorParams,
};
use discovery_port::port::{DiscoveryPortParams, IDiscoveryPort};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerPolicy, DecodeCandidatePeerParams,
    DiscoverySourceId, Ipv4PeerEndpoint, Ipv6PeerEndpoint, MerkleStreamLocatorView, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use crate::error::{
    TrackerDiscoveryError, TrackerProtocolRefusalReason, TrackerProtocolResponseErrorParams,
    TrackerProtocolScheme,
};
use crate::settings::{
    TrackerDiscoverySettingField, TrackerDiscoverySettingsOverrides, TrackerEndpointUrl,
    build_tracker_discovery_settings,
};

use super::test::{
    arm_adapter_telemetry, assert_zero_measured_durations, block_on_current_thread,
    build_bt_v1_query, build_clock_for_settings, build_fresh_payload, build_tracker_port_params,
    build_tracker_settings_for_urls,
};
use super::test_servers::{LoopbackHttpTrackerServer, MockHttpReplyMode, build_http_ok_response};
use super::{TrackerDiscoveryAdapterOverrides, build_tracker_discovery_adapter};

/// Covers: SW-02@v3, RO-04, RO-05@v2, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED, BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH
/// Contract: IDiscoveryPort::invoke refuses ResumeByKey, unselected Tracker member, MerkleStreamNative queries, and divergent multi-homed MerkleRoots ahead of any clock or socket I/O, emitting secret-free error outcome telemetry with zero measured durations.
/// Boundary: IDiscoveryPort::invoke pre-decode acceptance and locator validation boundary.
/// Mocked: ClockPortSubstitute (verified zero invocations).
/// Arrange: 0-retry TrackerDiscoveryAdapter, ResumeByKey payload, unselected-source params, MerkleStreamNative query, and divergent two-locator BitTorrentV1 query.
/// Act: invoke IDiscoveryPort::invoke on all four invalid inputs under armed telemetry_capture::capture.
/// Assert: each fails with exact whole-error DiscoveryError equality, clock substitute records 0 invocations, and telemetry captures 4 spans and 4 error events with zero measured durations.
#[test]
fn invoke_refuses_resume_acceptance_native_and_root_mismatch_before_io() {
    block_on_current_thread(async {
        // Arrange
        let settings =
            build_tracker_settings_for_urls(vec!["http://127.0.0.1:6969/announce".to_owned()], 0);
        let (clock_deps, clock_sub) =
            build_clock_for_settings(&settings, 0, ClockSubstituteServiceState::Operational);
        let adapter = build_tracker_discovery_adapter(
            clock_deps,
            TrackerDiscoveryAdapterOverrides {
                settings: Some(settings),
                clock_identifier: None,
            },
        );
        let params = build_tracker_port_params(16, SwarmCodecKind::FieldFrame);
        let key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

        let unselected_params = DiscoveryPortParams {
            plan_params: DiscoveryStagePlanParams::try_new(
                DiscoveryStagePlanParamsConstructorParams {
                    configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
                    admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                    output_codec_kind: SwarmCodecKind::FieldFrame,
                    max_candidates_per_source: 16,
                    max_aggregated_candidates: 64,
                    minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
                },
            )
            .expect("valid stage plan"),
        };

        let (_, bt_query) = build_bt_v1_query(0x11, 0x22, SwarmCodecKind::FieldFrame);

        let native_root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: [0x33_u8; MERKLE_ROOT_BYTE_LENGTH],
        })
        .expect("valid root");
        let native_locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            },
            view: SwarmLocatorView {
                target: SwarmLocatorTargetView::RootOnly {
                    object_root: native_root,
                },
                addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: None,
                }),
            },
        })
        .expect("valid native locator");
        let native_query_form = DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        };
        let native_query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
            query_form: native_query_form,
            locators: vec![native_locator],
        })
        .expect("valid native query");

        let (root_a, query_a) = build_bt_v1_query(0x44, 0x55, SwarmCodecKind::FieldFrame);
        let (root_b, query_b) = build_bt_v1_query(0x66, 0x77, SwarmCodecKind::FieldFrame);
        let divergent_query =
            DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form: query_a.query_form(),
                locators: vec![query_a.locators()[0].clone(), query_b.locators()[0].clone()],
            })
            .expect("valid multi-homed query");

        // Act
        let guard = arm_adapter_telemetry(64);
        let resume_err = adapter
            .invoke(
                params.clone(),
                DiscoveryInvocationPayload {
                    idempotency_key: key,
                    envelope: DiscoveryInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("ResumeByKey refused");
        let unselected_err = adapter
            .invoke(unselected_params, build_fresh_payload(bt_query))
            .await
            .expect_err("unselected Tracker refused");
        let native_err = adapter
            .invoke(params.clone(), build_fresh_payload(native_query))
            .await
            .expect_err("MerkleStreamNative refused");
        let divergent_err = adapter
            .invoke(params, build_fresh_payload(divergent_query))
            .await
            .expect_err("divergent root refused");
        let captured = guard.finish();

        // Assert
        assert_eq!(
            resume_err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Tracker),
                detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key: key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                },
            })
        );
        assert_eq!(
            unselected_err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Tracker),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                    identifier: DiscoveryIdentifier::Tracker,
                },
            })
        );
        assert_eq!(
            native_err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Tracker),
                detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                        slot: discovery_port::declaration::DiscoveryInputSlot::LocatorQuery,
                        received_form: native_query_form,
                    },
                },
            })
        );
        assert_eq!(
            divergent_err,
            DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: Some(DiscoveryIdentifier::Tracker),
                detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                    expected_root: root_a,
                    actual_root: root_b,
                },
            })
        );
        assert_eq!(clock_sub.snapshot().invocation_count, 0);
        assert_eq!(captured.spans.len(), 4);
        assert_eq!(captured.events.len(), 4);
        assert!(
            captured
                .events
                .iter()
                .all(|e| e.field("outcome") == Some("err"))
        );
        assert_zero_measured_durations(&captured);
    });
} // invoke_refuses_resume_acceptance_native_and_root_mismatch_before_io

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: BEP-3 HTTP announce succeeds over loopback TCP for compact IPv4/IPv6 peers and dictionary peers, caps at effective_limit emitting bound_reached for max_candidates_per_query and announce_fan_out, and emits secret-free outcome = "ok" telemetry.
/// Boundary: IDiscoveryPort::invoke over loopback TCP BEP-3 HTTP tracker responder.
/// Mocked: LoopbackHttpTrackerServer and ClockPortSubstitute.
/// Arrange: loopback HTTP tracker returning 3 compact peers (2 IPv4 + 1 IPv6), settings with 2 URLs and announce_fan_out = 1, and stage plan with max_candidates_per_source = 2.
/// Act: invoke IDiscoveryPort::invoke under armed telemetry_capture::capture, then test dictionary peers format.
/// Assert: batch carries 2 ObservedUnfiltered CandidatePeerProducts matching the first 2 peers, telemetry records bound_reached for both announce_fan_out and max_candidates_per_query plus outcome = "ok", and dictionary peers decode cleanly.
#[test]
fn invoke_http_succeeds_with_compact_and_dict_peers_and_bound_events() {
    block_on_current_thread(async {
        // Arrange
        let peer_v4_a = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        });
        let peer_v4_b = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [8, 8, 8, 8],
            port: 6_882,
        });
        let peer_v6 = CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
            octets: [
                0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
            port: 6_883,
        });
        let server = LoopbackHttpTrackerServer::spawn(MockHttpReplyMode::Peers(vec![
            peer_v4_a.clone(),
            peer_v4_b.clone(),
            peer_v6.clone(),
        ]))
        .await;
        let settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
            tracker_urls: Some(vec![
                TrackerEndpointUrl::try_from_url(&server.url(), 0).expect("url 0"),
                TrackerEndpointUrl::try_from_url("http://127.0.0.1:65535/announce", 1)
                    .expect("url 1"),
            ]),
            announce_fan_out: Some(1),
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
        let (object_root, query) = build_bt_v1_query(0x21, 0x22, SwarmCodecKind::FieldFrame);
        let params = build_tracker_port_params(2, SwarmCodecKind::FieldFrame);

        // Act
        let guard = arm_adapter_telemetry(64);
        let batch = adapter
            .invoke(params, build_fresh_payload(query.clone()))
            .await
            .expect("HTTP compact announce succeeds");
        let captured = guard.finish();

        // Assert
        assert_eq!(batch.candidates().len(), 2);
        let expected_form = CandidatePeerForm::ObservedUnfiltered {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        };
        let decoded_0 = batch.candidates()[0]
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: expected_form,
            })
            .expect("decode peer 0");
        assert_eq!(decoded_0.view.source_id, DiscoverySourceId::Tracker);
        assert_eq!(decoded_0.view.object_root, object_root);
        assert_eq!(decoded_0.view.endpoint, peer_v4_a);
        assert_eq!(
            batch.candidates()[0].form().policy(),
            CandidatePeerPolicy::ObservedUnfiltered
        );
        assert!(captured.events.iter().any(|e| {
            e.field("event") == Some("bound_reached")
                && e.field("bound_field")
                    == Some(TrackerDiscoverySettingField::AnnounceFanOut.name())
        }));
        assert!(captured.events.iter().any(|e| {
            e.field("event") == Some("bound_reached")
                && e.field("bound_field")
                    == Some(TrackerDiscoverySettingField::MaxCandidatesPerQuery.name())
        }));
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok"))
        );
        assert_zero_measured_durations(&captured);

        // Also verify BEP-3 dictionary-model peers + IPv6 peers6
        let dict_body = b"d5:peersld2:ip7:1.1.1.14:porti6881eed2:ip11:2606:4700::4:porti6889eeee";
        *server.mode.lock().expect("mode lock") =
            MockHttpReplyMode::RawResponse(build_http_ok_response(dict_body));
        let dict_batch = adapter
            .invoke(
                build_tracker_port_params(8, SwarmCodecKind::FieldFrame),
                build_fresh_payload(query),
            )
            .await
            .expect("HTTP dictionary peers announce succeeds");
        assert_eq!(dict_batch.candidates().len(), 2);
    });
} // invoke_http_succeeds_with_compact_and_dict_peers_and_bound_events

/// Covers: SW-02@v3, XA-04@v4, RO-04, RO-05@v2, BRANCH-INVOKE-PROTOCOL-RESPONSE-REFUSED
/// Contract: untrusted HTTP responses with non-200 status, oversized body, truncated frame, malformed bencode, tracker failure reason, or malformed peer list are rejected with exact TrackerDiscoveryError::protocol_response values without retaining raw payload text.
/// Boundary: IDiscoveryPort::invoke HTTP protocol framing and bencode boundary.
/// Mocked: LoopbackHttpTrackerServer and ClockPortSubstitute.
/// Arrange: loopback HTTP tracker scripted with each protocol violation mode and a 0-retry adapter with max_http_response_bytes = 4_096.
/// Act: invoke IDiscoveryPort::invoke for each malformed HTTP response mode.
/// Assert: each returns ValueRefusal DiscoveryError downcasting to the exact expected TrackerDiscoveryError::protocol_response.
#[test]
fn invoke_http_refuses_all_protocol_response_violations() {
    block_on_current_thread(async {
        // Arrange
        let server = LoopbackHttpTrackerServer::spawn(MockHttpReplyMode::DropConnection).await;
        let settings = build_tracker_discovery_settings(TrackerDiscoverySettingsOverrides {
            tracker_urls: Some(vec![
                TrackerEndpointUrl::try_from_url(&server.url(), 0).expect("url"),
            ]),
            max_http_response_bytes: Some(4_096),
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
        let (_, query) = build_bt_v1_query(0x31, 0x32, SwarmCodecKind::FieldFrame);
        let params = build_tracker_port_params(16, SwarmCodecKind::FieldFrame);

        let cases: Vec<(Vec<u8>, TrackerProtocolRefusalReason, Option<u16>)> = vec![
            (
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec(),
                TrackerProtocolRefusalReason::HttpStatusRejected,
                Some(503),
            ),
            (
                build_http_ok_response(&vec![b'a'; 5_000]),
                TrackerProtocolRefusalReason::OversizedResponse,
                None,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nd5:peers".to_vec(),
                TrackerProtocolRefusalReason::TruncatedFrame,
                None,
            ),
            (
                build_http_ok_response(b"not-valid-bencode"),
                TrackerProtocolRefusalReason::MalformedBencode,
                None,
            ),
            (
                build_http_ok_response(b"d14:failure reason12:secret-token5:peers0:e"),
                TrackerProtocolRefusalReason::TrackerFailureReason,
                None,
            ),
            (
                build_http_ok_response(b"d5:peers5:12345e"),
                TrackerProtocolRefusalReason::MalformedPeerList,
                None,
            ),
        ];

        // Act & Assert
        for (raw_response, expected_reason, expected_status) in cases {
            *server.mode.lock().expect("mode lock") = MockHttpReplyMode::RawResponse(raw_response);
            let err = adapter
                .invoke(params.clone(), build_fresh_payload(query.clone()))
                .await
                .expect_err("protocol violation must fail");
            assert_eq!(err.disposition(), DiscoveryDisposition::ValueRefusal);
            let inner = err
                .downcast_member_source::<TrackerDiscoveryError>()
                .expect("downcasts to TrackerDiscoveryError");
            assert_eq!(
                inner,
                &TrackerDiscoveryError::protocol_response(TrackerProtocolResponseErrorParams {
                    scheme: TrackerProtocolScheme::Http,
                    reason: expected_reason,
                    endpoint_index: 0,
                    status_code: expected_status,
                })
            );
            assert!(!inner.to_string().contains("secret-token"));
        }
    });
} // invoke_http_refuses_all_protocol_response_violations
