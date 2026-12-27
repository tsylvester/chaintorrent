//! Deterministic loopback HTTP (BEP-3) and UDP (BEP-15) `discovery-port` producer,
//! consumer, and port-contract runner verification for [`TrackerDiscoveryAdapter`]
//! (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use clock_port::port_substitute::ClockSubstituteServiceState;
use discovery_port::call::{
    DiscoveryConsumerContractDepsOverrides, DiscoveryConsumerContractParamsOverrides,
    DiscoveryConsumerContractPayloadOverrides, DiscoveryProducerContractDepsOverrides,
    DiscoveryProducerContractParamsOverrides, DiscoveryProducerContractPayloadOverrides,
    NoopDiscoveryContractFixtureOverrides, build_discovery_consumer_contract_deps,
    build_discovery_consumer_contract_params, build_discovery_consumer_contract_payload,
    build_discovery_producer_contract_deps, build_discovery_producer_contract_params,
    build_discovery_producer_contract_payload, build_noop_discovery_contract_fixture,
    run_discovery_consumer_contract, run_discovery_producer_contract,
};
use discovery_port::port::IDiscoveryPort;
use discovery_port::port_substitute::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryOuterEdgeFault, DiscoveryPortContractDepsOverrides,
    DiscoveryPortContractParamsOverrides, DiscoveryPortContractPayloadOverrides,
    DiscoveryPortContractScenario, IDiscoveryPortContractHarness,
    build_discovery_port_contract_deps, build_discovery_port_contract_params,
    build_discovery_port_contract_payload, run_discovery_port_contract,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{CandidatePeerEndpoint, Ipv4PeerEndpoint};

use super::test::{
    arm_adapter_telemetry, assert_zero_measured_durations, block_on_current_thread,
    build_clock_for_settings, build_tracker_settings_for_urls,
};
use super::test_servers::{
    LoopbackHttpTrackerServer, LoopbackUdpTrackerServer, MockHttpReplyMode, MockUdpReplyMode,
    build_http_ok_response,
};
use super::{TrackerDiscoveryAdapterOverrides, build_tracker_discovery_adapter};

struct LoopbackHttpTrackerContractHarness {
    mode: Arc<Mutex<MockHttpReplyMode>>,
    one_shot_modes: Arc<Mutex<VecDeque<MockHttpReplyMode>>>,
    announced_root: Mutex<Option<MerkleRoot>>,
    default_peers: Vec<CandidatePeerEndpoint>,
}

impl IDiscoveryPortContractHarness for LoopbackHttpTrackerContractHarness {
    fn apply_scenario(
        &self,
        _params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn {
        match payload.scenario {
            DiscoveryPortContractScenario::ResetAvailable => {
                if let Ok(mut root_guard) = self.announced_root.lock() {
                    *root_guard = None;
                }
                if let Ok(mut queue) = self.one_shot_modes.lock() {
                    queue.clear();
                }
                if let Ok(mut guard) = self.mode.lock() {
                    *guard = MockHttpReplyMode::Peers(self.default_peers.clone());
                }
            }
            DiscoveryPortContractScenario::EmptySwarm { object_root } => {
                let is_distinct_root = self
                    .announced_root
                    .lock()
                    .ok()
                    .and_then(|guard| *guard)
                    .is_some_and(|announced| announced != object_root);
                if is_distinct_root {
                    if let Ok(mut queue) = self.one_shot_modes.lock() {
                        queue.push_back(MockHttpReplyMode::Peers(Vec::new()));
                    }
                } else if let Ok(mut guard) = self.mode.lock() {
                    *guard = MockHttpReplyMode::Peers(Vec::new());
                }
            }
            DiscoveryPortContractScenario::AnnouncedSwarm {
                object_root,
                endpoints,
            } => {
                if let Ok(mut root_guard) = self.announced_root.lock() {
                    *root_guard = Some(object_root);
                }
                if let Ok(mut guard) = self.mode.lock() {
                    *guard = MockHttpReplyMode::Peers(endpoints.endpoints().to_vec());
                }
            }
            DiscoveryPortContractScenario::OuterEdgeFault(fault) => {
                let next_mode = match fault {
                    DiscoveryOuterEdgeFault::TransportUnavailable
                    | DiscoveryOuterEdgeFault::RequestDeadlineElapsed => {
                        MockHttpReplyMode::DropConnection
                    }
                    DiscoveryOuterEdgeFault::RemoteTargetRefusal => MockHttpReplyMode::RawResponse(
                        build_http_ok_response(b"d14:failure reason10:untracked!e"),
                    ),
                    DiscoveryOuterEdgeFault::RemoteProtocolCorruption => {
                        MockHttpReplyMode::RawResponse(build_http_ok_response(b"corrupt-bencode"))
                    }
                };
                if let Ok(mut guard) = self.mode.lock() {
                    *guard = next_mode;
                }
            }
        }
        Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
    }
}

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED, BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH, BRANCH-INVOKE-SOCKET-TRANSPORT-OR-RETRY-EXHAUSTED, BRANCH-INVOKE-PROTOCOL-RESPONSE-REFUSED
/// Contract: TrackerDiscoveryAdapter wired over a deterministic loopback BEP-3 HTTP tracker and ClockPortSubstitute passes run_discovery_producer_contract, run_discovery_consumer_contract, and run_discovery_port_contract with zero measured durations in telemetry.
/// Boundary: IDiscoveryPort process boundary between discovery-port contract runners and TrackerDiscoveryAdapter over loopback TCP HTTP.
/// Mocked: LoopbackHttpTrackerServer, ClockPortSubstitute, and NoopDiscoveryContractFixture.
/// Arrange: spawn LoopbackHttpTrackerServer with one public IPv4 peer, build a 0-retry TrackerDiscoveryAdapter wired to ClockPortSubstitute, and wrap it with LoopbackHttpTrackerContractHarness.
/// Act: execute run_discovery_producer_contract, run_discovery_consumer_contract, and run_discovery_port_contract under armed telemetry_capture::capture.
/// Assert: all three runners succeed with positive verified case counts, captured telemetry contains spans and events, and zero measured duration fields appear.
#[test]
fn http_tracker_adapter_passes_discovery_port_contract_runners() {
    block_on_current_thread(async {
        // Arrange
        let default_peers = vec![CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        })];
        let server =
            LoopbackHttpTrackerServer::spawn(MockHttpReplyMode::Peers(default_peers.clone())).await;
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
        let member_decl = adapter.member_declaration().clone();
        let port: Arc<dyn IDiscoveryPort> = Arc::new(adapter);
        let fixture: Arc<dyn discovery_port::call::IDiscoveryContractFixture> = Arc::new(
            build_noop_discovery_contract_fixture(NoopDiscoveryContractFixtureOverrides),
        );
        let harness: Arc<dyn IDiscoveryPortContractHarness> =
            Arc::new(LoopbackHttpTrackerContractHarness {
                mode: Arc::clone(&server.mode),
                one_shot_modes: Arc::clone(&server.one_shot_modes),
                announced_root: Mutex::new(None),
                default_peers,
            });
        let key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

        // Act
        let producer_deps = build_discovery_producer_contract_deps(
            Arc::clone(&port),
            Arc::clone(&fixture),
            DiscoveryProducerContractDepsOverrides,
        );
        let producer_out = run_discovery_producer_contract(
            &producer_deps,
            build_discovery_producer_contract_params(DiscoveryProducerContractParamsOverrides {
                declaration: Some(member_decl.clone()),
                seeder_map_chain_service: Some(None),
                cases_per_accepted_form: Some(1),
            }),
            build_discovery_producer_contract_payload(DiscoveryProducerContractPayloadOverrides {
                idempotency_key: Some(key),
                regression_cases: Some(Vec::new()),
            }),
        )
        .await
        .expect("HTTP TrackerDiscoveryAdapter passes run_discovery_producer_contract");

        let consumer_deps = build_discovery_consumer_contract_deps(
            Arc::clone(&port),
            Arc::clone(&fixture),
            DiscoveryConsumerContractDepsOverrides,
        );
        let consumer_out = run_discovery_consumer_contract(
            &consumer_deps,
            build_discovery_consumer_contract_params(DiscoveryConsumerContractParamsOverrides {
                declaration: Some(member_decl.clone()),
                seeder_map_chain_service: Some(None),
                cases_per_accepted_form: Some(1),
            }),
            build_discovery_consumer_contract_payload(DiscoveryConsumerContractPayloadOverrides {
                idempotency_key: Some(key),
                regression_cases: Some(Vec::new()),
            }),
        )
        .await
        .expect("HTTP TrackerDiscoveryAdapter passes run_discovery_consumer_contract");

        let port_deps = build_discovery_port_contract_deps(
            Arc::clone(&port),
            Arc::clone(&fixture),
            Arc::clone(&harness),
            DiscoveryPortContractDepsOverrides,
        );
        let guard = arm_adapter_telemetry(16_384);
        let port_out = run_discovery_port_contract(
            &port_deps,
            build_discovery_port_contract_params(DiscoveryPortContractParamsOverrides {
                declaration: Some(member_decl),
                seeder_map_chain_service: Some(None),
                cases_per_accepted_form: Some(1),
            }),
            build_discovery_port_contract_payload(DiscoveryPortContractPayloadOverrides {
                idempotency_key: Some(key),
                producer_regressions: Some(Vec::new()),
                consumer_regressions: Some(Vec::new()),
            }),
        )
        .await
        .expect("HTTP TrackerDiscoveryAdapter passes run_discovery_port_contract");
        let captured = guard.finish();

        // Assert
        assert!(producer_out.cases_verified > 0);
        assert!(consumer_out.cases_verified > 0);
        assert!(port_out.total_cases_verified > 0);
        assert!(!captured.spans.is_empty());
        assert!(!captured.events.is_empty());
        assert_zero_measured_durations(&captured);
    });
} // http_tracker_adapter_passes_discovery_port_contract_runners

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED, BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH
/// Contract: TrackerDiscoveryAdapter wired over a deterministic loopback BEP-15 UDP tracker and ClockPortSubstitute passes run_discovery_producer_contract and run_discovery_consumer_contract with zero measured durations in telemetry.
/// Boundary: IDiscoveryPort process boundary between discovery-port producer/consumer contract runners and TrackerDiscoveryAdapter over loopback UDP BEP-15.
/// Mocked: LoopbackUdpTrackerServer, ClockPortSubstitute, and NoopDiscoveryContractFixture.
/// Arrange: spawn LoopbackUdpTrackerServer with one public IPv4 peer and build a 0-retry TrackerDiscoveryAdapter wired to ClockPortSubstitute.
/// Act: execute run_discovery_producer_contract and run_discovery_consumer_contract under armed telemetry_capture::capture.
/// Assert: both runners succeed with positive verified case counts, captured telemetry contains spans and events, and zero measured duration fields appear.
#[test]
fn udp_tracker_adapter_passes_discovery_port_producer_and_consumer_contracts() {
    block_on_current_thread(async {
        // Arrange
        let default_peers = vec![CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        })];
        let server = LoopbackUdpTrackerServer::spawn(MockUdpReplyMode::Peers(default_peers)).await;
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
        let member_decl = adapter.member_declaration().clone();
        let port: Arc<dyn IDiscoveryPort> = Arc::new(adapter);
        let fixture: Arc<dyn discovery_port::call::IDiscoveryContractFixture> = Arc::new(
            build_noop_discovery_contract_fixture(NoopDiscoveryContractFixtureOverrides),
        );
        let key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

        // Act
        let guard = arm_adapter_telemetry(16_384);
        let producer_deps = build_discovery_producer_contract_deps(
            Arc::clone(&port),
            Arc::clone(&fixture),
            DiscoveryProducerContractDepsOverrides,
        );
        let producer_out = run_discovery_producer_contract(
            &producer_deps,
            build_discovery_producer_contract_params(DiscoveryProducerContractParamsOverrides {
                declaration: Some(member_decl.clone()),
                seeder_map_chain_service: Some(None),
                cases_per_accepted_form: Some(1),
            }),
            build_discovery_producer_contract_payload(DiscoveryProducerContractPayloadOverrides {
                idempotency_key: Some(key),
                regression_cases: Some(Vec::new()),
            }),
        )
        .await
        .expect("UDP TrackerDiscoveryAdapter passes run_discovery_producer_contract");

        let consumer_deps = build_discovery_consumer_contract_deps(
            Arc::clone(&port),
            Arc::clone(&fixture),
            DiscoveryConsumerContractDepsOverrides,
        );
        let consumer_out = run_discovery_consumer_contract(
            &consumer_deps,
            build_discovery_consumer_contract_params(DiscoveryConsumerContractParamsOverrides {
                declaration: Some(member_decl),
                seeder_map_chain_service: Some(None),
                cases_per_accepted_form: Some(1),
            }),
            build_discovery_consumer_contract_payload(DiscoveryConsumerContractPayloadOverrides {
                idempotency_key: Some(key),
                regression_cases: Some(Vec::new()),
            }),
        )
        .await
        .expect("UDP TrackerDiscoveryAdapter passes run_discovery_consumer_contract");
        let captured = guard.finish();

        // Assert
        assert!(producer_out.cases_verified > 0);
        assert!(consumer_out.cases_verified > 0);
        assert!(!captured.spans.is_empty());
        assert!(!captured.events.is_empty());
        assert_zero_measured_durations(&captured);
    });
} // udp_tracker_adapter_passes_discovery_port_producer_and_consumer_contracts
