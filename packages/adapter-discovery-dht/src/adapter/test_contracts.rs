//! Deterministic loopback-UDP `discovery-port` producer, consumer, and port-contract runner
//! verification for [`DhtDiscoveryAdapter`] (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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

use crate::settings::{DhtDiscoverySettingsOverrides, DhtUdpBindScope};

use super::test::{
    LoopbackKrpcServer, MockKrpcReplyMode, arm_adapter_telemetry, assert_zero_measured_durations,
    block_on_current_thread, build_clock_for_declaration, build_scoped_declaration,
};
use super::{
    DhtDiscoveryAdapterOverrides, DhtDiscoverySocketBindingOverrides, build_dht_discovery_adapter,
    build_dht_discovery_socket_binding,
};

struct LoopbackDhtContractHarness {
    mode: Arc<Mutex<MockKrpcReplyMode>>,
    one_shot_modes: Arc<Mutex<VecDeque<MockKrpcReplyMode>>>,
    announced_root: Mutex<Option<MerkleRoot>>,
    default_peers: Vec<CandidatePeerEndpoint>,
}

impl IDiscoveryPortContractHarness for LoopbackDhtContractHarness {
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
                    *guard = MockKrpcReplyMode::Peers(self.default_peers.clone());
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
                        queue.push_back(MockKrpcReplyMode::Peers(Vec::new()));
                    }
                } else if let Ok(mut guard) = self.mode.lock() {
                    *guard = MockKrpcReplyMode::Peers(Vec::new());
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
                    *guard = MockKrpcReplyMode::Peers(endpoints.endpoints().to_vec());
                }
            }
            DiscoveryPortContractScenario::OuterEdgeFault(fault) => {
                let next_mode = match fault {
                    DiscoveryOuterEdgeFault::TransportUnavailable => MockKrpcReplyMode::RemoteError,
                    DiscoveryOuterEdgeFault::RequestDeadlineElapsed => MockKrpcReplyMode::Silent,
                    DiscoveryOuterEdgeFault::RemoteTargetRefusal => {
                        MockKrpcReplyMode::MalformedBencode
                    }
                    DiscoveryOuterEdgeFault::RemoteProtocolCorruption => {
                        MockKrpcReplyMode::InvalidCompactPeerPayload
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

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH, BRANCH-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-INVOKE-ACCEPTANCE-OR-RECEIPT-REFUSED, BRANCH-INVOKE-LOCATOR-DECODE-OR-ROOT-MISMATCH, BRANCH-INVOKE-BOOTSTRAP-UNREACHABLE, BRANCH-INVOKE-KRPC-PROTOCOL-REFUSAL
/// Contract: DhtDiscoveryAdapter wired over a deterministic loopback-UDP KRPC responder and ClockPortSubstitute passes run_discovery_producer_contract, run_discovery_consumer_contract, and run_discovery_port_contract with zero measured durations in telemetry.
/// Boundary: IDiscoveryPort process boundary between discovery-port runners and DhtDiscoveryAdapter over loopback UDP KRPC and clock-port.
/// Mocked: deterministic LoopbackKrpcServer UDP responder, ClockPortSubstitute, and NoopDiscoveryContractFixture.
/// Arrange: spawn LoopbackKrpcServer with one public IPv4 peer, build a 0-retry LoopbackOnly DhtDiscoveryAdapter wired to ClockPortSubstitute, and wrap it with LoopbackDhtContractHarness.
/// Act: execute run_discovery_producer_contract, run_discovery_consumer_contract, and run_discovery_port_contract under armed telemetry_capture::capture.
/// Assert: all three runners succeed with positive verified case counts, captured telemetry contains spans and events, and no span or event carries a measured duration field.
#[test]
fn adapter_passes_discovery_port_producer_consumer_and_port_contract_runners() {
    block_on_current_thread(async {
        // Arrange
        let default_peers = vec![CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: [1, 1, 1, 1],
            port: 6_881,
        })];
        let server =
            LoopbackKrpcServer::spawn(MockKrpcReplyMode::Peers(default_peers.clone())).await;
        let decl = build_scoped_declaration(DhtDiscoverySettingsOverrides {
            udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
            max_retry_attempts: Some(0),
            ..Default::default()
        });
        let (clock_deps, _) =
            build_clock_for_declaration(&decl, 0, ClockSubstituteServiceState::Operational);
        let binding = build_dht_discovery_socket_binding(DhtDiscoverySocketBindingOverrides {
            udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
            bind_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            bootstrap_addrs: Some(vec![server.addr]),
        });
        let adapter = build_dht_discovery_adapter(
            clock_deps,
            DhtDiscoveryAdapterOverrides {
                declaration: Some(decl.clone()),
                clock_identifier: None,
                socket_binding: Some(binding),
            },
        );
        let member_decl = adapter.member_declaration().clone();
        let port: Arc<dyn IDiscoveryPort> = Arc::new(adapter);
        let fixture: Arc<dyn discovery_port::call::IDiscoveryContractFixture> = Arc::new(
            build_noop_discovery_contract_fixture(NoopDiscoveryContractFixtureOverrides),
        );
        let harness: Arc<dyn IDiscoveryPortContractHarness> =
            Arc::new(LoopbackDhtContractHarness {
                mode: Arc::clone(&server.mode),
                one_shot_modes: Arc::clone(&server.one_shot_modes),
                announced_root: Mutex::new(None),
                default_peers,
            });
        let key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

        // Act
        // 1. Producer contract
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
        .expect("DhtDiscoveryAdapter passes run_discovery_producer_contract");

        // 2. Consumer contract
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
        .expect("DhtDiscoveryAdapter passes run_discovery_consumer_contract");

        // 3. Full port contract with telemetry capture armed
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
        .expect("DhtDiscoveryAdapter passes run_discovery_port_contract");
        let captured = guard.finish();

        // Assert
        assert!(producer_out.cases_verified > 0);
        assert!(consumer_out.cases_verified > 0);
        assert!(port_out.total_cases_verified > 0);
        assert!(!captured.spans.is_empty());
        assert!(!captured.events.is_empty());
        assert_zero_measured_durations(&captured);
    });
} // adapter_passes_discovery_port_producer_consumer_and_port_contract_runners
