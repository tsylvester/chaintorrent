//! Deterministic loopback-UDP `discovery-port` producer, consumer, and port-contract runner
//! verification over real [`LocalDiscoveryAdapter`] instances paired with [`ClockPortSubstitute`]
//! and [`telemetry_capture::capture`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::build_stage_idempotency_key;
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
    DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
    DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
};
use discovery_port::call::{
    DiscoveryConsumerContractDeps, DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload, DiscoveryProducerContractDeps,
    DiscoveryProducerContractParams, DiscoveryProducerContractPayload, IDiscoveryContractFixture,
    SeedDiscoveryContractQueryParams, SeedDiscoveryContractQueryPayload,
    SeedDiscoveryContractQueryReturn, SeedDiscoveryContractQuerySuccessReturn,
    run_discovery_consumer_contract, run_discovery_producer_contract,
};
use discovery_port::port_substitute::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryOuterEdgeFault, DiscoveryPortContractDeps, DiscoveryPortContractParams,
    DiscoveryPortContractPayload, DiscoveryPortContractScenario, IDiscoveryPortContractHarness,
    run_discovery_port_contract,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{CandidatePeerEndpoint, Ipv4PeerEndpoint};
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::declaration::{
    DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryParams, DeclareLocalDiscoveryPayload,
    LocalDiscoveryDeclaration, declare_local_discovery,
};
use crate::error::{LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase};
use crate::settings::{
    LocalDiscoverySettingsOverrides, LocalInterfaceScope, build_local_discovery_settings,
};

use super::interface::TestSocketFaultMode;
use super::{
    LOCAL_DISCOVERY_TRACING_TARGET, LocalDiscoveryAdapter,
    LocalDiscoveryAdapterConstructorParamsOverrides, LocalDiscoverySocketBinding,
    LocalDiscoverySocketBindingParams, build_local_discovery_adapter,
};

struct LoopbackResponderState {
    peers_by_root: BTreeMap<MerkleRoot, Vec<CandidatePeerEndpoint>>,
}

struct LoopbackContractHarness {
    adapter: Arc<LocalDiscoveryAdapter>,
    state: Arc<Mutex<LoopbackResponderState>>,
}

impl IDiscoveryContractFixture for LoopbackContractHarness {
    fn seed_query(
        &self,
        _params: SeedDiscoveryContractQueryParams,
        payload: SeedDiscoveryContractQueryPayload,
    ) -> SeedDiscoveryContractQueryReturn {
        if let Some(seed_query) = payload.seed_query {
            self.adapter.set_test_socket_fault(None);
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.peers_by_root.insert(
                seed_query.expected_object_root,
                vec![CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                    octets: [1, 1, 1, 1],
                    port: 6_881,
                })],
            );
            Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: true })
        } else {
            Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: false })
        }
    }
}

impl IDiscoveryPortContractHarness for LoopbackContractHarness {
    fn apply_scenario(
        &self,
        _params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn {
        match payload.scenario {
            DiscoveryPortContractScenario::ResetAvailable => {
                self.adapter.set_test_socket_fault(None);
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.peers_by_root.clear();
            }
            DiscoveryPortContractScenario::EmptySwarm { object_root } => {
                self.adapter.set_test_socket_fault(None);
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.peers_by_root.remove(&object_root);
            }
            DiscoveryPortContractScenario::AnnouncedSwarm {
                object_root,
                endpoints,
            } => {
                self.adapter.set_test_socket_fault(None);
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard
                    .peers_by_root
                    .insert(object_root, endpoints.endpoints().to_vec());
            }
            DiscoveryPortContractScenario::OuterEdgeFault(fault) => match fault {
                DiscoveryOuterEdgeFault::TransportUnavailable => {
                    self.adapter
                        .set_test_socket_fault(Some(TestSocketFaultMode::SendIo {
                            phase: LocalDiscoverySocketPhase::BroadcastSend,
                            io_kind: LocalDiscoverySocketErrorKind::PermissionDenied,
                            remaining_failures: 8,
                        }));
                }
                DiscoveryOuterEdgeFault::RequestDeadlineElapsed => {
                    self.adapter
                        .set_test_socket_fault(Some(TestSocketFaultMode::CallDeadlineExpired));
                }
                DiscoveryOuterEdgeFault::RemoteTargetRefusal
                | DiscoveryOuterEdgeFault::RemoteProtocolCorruption => {
                    self.adapter.set_test_socket_fault(Some(
                        TestSocketFaultMode::MalformedDatagram {
                            datagram_byte_length: 12,
                        },
                    ));
                }
            },
        }
        Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
    }
}

fn build_contract_declaration() -> LocalDiscoveryDeclaration {
    let settings = build_local_discovery_settings(LocalDiscoverySettingsOverrides {
        interface_scope: Some(LocalInterfaceScope::LoopbackOnly),
        max_retry_attempts: Some(1),
        ..LocalDiscoverySettingsOverrides::default()
    });
    declare_local_discovery(
        &DeclareLocalDiscoveryDeps {},
        DeclareLocalDiscoveryParams {},
        DeclareLocalDiscoveryPayload::SettingsScoped(settings),
    )
    .expect("settings-scoped declaration must build")
    .declaration
}

fn build_contract_clock_deps(decl: &LocalDiscoveryDeclaration) -> CallClockDeps {
    let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: decl.retry_initial_backoff_millis(),
        max_ceiling_millis: decl.retry_backoff_ceiling_millis(),
        max_attempts: u32::from(decl.max_retry_attempts()),
    })
    .expect("retry bounds must build");
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
        accepted_request_forms: BTreeSet::from([
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::RetryBackoffWait(bounds),
        ]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("clock declaration must build");
    let clock_sub = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: clock_decl.clone(),
        initial_service_state: ClockSubstituteServiceState::Operational,
        initial_wall_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
        initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis: DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS,
        couple_retry_wait_to_wall_clock: true,
        queued_faults: Vec::new(),
    })
    .expect("clock substitute must build");
    CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(clock_sub),
            },
        )]),
    }
}

async fn spawn_loopback_responder() -> (
    SocketAddr,
    Arc<Mutex<LoopbackResponderState>>,
    tokio::task::JoinHandle<()>,
) {
    let socket =
        tokio::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("loopback responder must bind");
    let addr = socket.local_addr().expect("responder local_addr");
    let state = Arc::new(Mutex::new(LoopbackResponderState {
        peers_by_root: BTreeMap::new(),
    }));
    let server_state = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        let mut buf = [0_u8; 1_472];
        while let Ok((len, peer_addr)) = socket.recv_from(&mut buf).await {
            if let Ok(query_root) = super::wire::decode_query_datagram(&buf[..len]) {
                let peers = {
                    let guard = server_state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard
                        .peers_by_root
                        .get(&query_root)
                        .cloned()
                        .unwrap_or_default()
                };
                let response = super::wire::encode_peer_response_datagram(&query_root, &peers);
                let _ = socket.send_to(&response, peer_addr).await;
            }
        }
    });
    (addr, state, handle)
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    async fn finish(mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Covers: SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2, BRANCH-INVOKE-SUCCESS-CANDIDATE-BATCH
/// Contract: LocalDiscoveryAdapter satisfies run_discovery_producer_contract, run_discovery_consumer_contract, and run_discovery_port_contract over loopback UDP with ClockPortSubstitute and emits secret-free tracing telemetry with zero measured durations.
/// Arrange: loopback UDP responder guarded by AbortOnDrop, SettingsScoped LocalDiscoveryAdapter wired to ClockPortSubstitute, LoopbackContractHarness, and armed telemetry capture.
/// Act: run discovery producer, consumer, and port contract runners, abort and join the responder task, and finish telemetry capture.
/// Assert: all three runners verify positive case counts, spans and both ok/err outcome events are captured, and zero duration fields appear.
#[test]
fn adapter_passes_discovery_producer_consumer_and_port_contract_runners() {
    super::test::run_async(async {
        // Arrange
        let (responder_addr, responder_state, responder_handle) = spawn_loopback_responder().await;
        let responder_guard = AbortOnDrop(Some(responder_handle));
        let decl = build_contract_declaration();
        let clock_deps = build_contract_clock_deps(&decl);
        let binding = LocalDiscoverySocketBinding::try_new(LocalDiscoverySocketBindingParams {
            interface_scope: LocalInterfaceScope::LoopbackOnly,
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            target_addr: responder_addr,
        })
        .expect("loopback binding must build");
        let adapter = Arc::new(build_local_discovery_adapter(
            clock_deps,
            LocalDiscoveryAdapterConstructorParamsOverrides {
                declaration: Some(decl.clone()),
                socket_binding: Some(binding),
                ..LocalDiscoveryAdapterConstructorParamsOverrides::default()
            },
        ));
        let harness = Arc::new(LoopbackContractHarness {
            adapter: Arc::clone(&adapter),
            state: responder_state,
        });
        let key = build_stage_idempotency_key(Default::default());

        let capture_guard = arm(ArmCaptureParams {
            targets: vec![LOCAL_DISCOVERY_TRACING_TARGET.to_owned()],
            max_records: 16_384,
        });

        let port_handle: Arc<dyn discovery_port::port::IDiscoveryPort> = adapter;
        let fixture_clone = Arc::clone(&harness);
        let fixture_handle: Arc<dyn IDiscoveryContractFixture> = fixture_clone;
        let harness_handle: Arc<dyn IDiscoveryPortContractHarness> = harness;

        // Act
        let producer_out = run_discovery_producer_contract(
            &DiscoveryProducerContractDeps {
                port: Arc::clone(&port_handle),
                fixture: Arc::clone(&fixture_handle),
            },
            DiscoveryProducerContractParams {
                declaration: decl.member_declaration().clone(),
                seeder_map_chain_service: None,
                cases_per_accepted_form: 1,
            },
            DiscoveryProducerContractPayload {
                idempotency_key: key,
                regression_cases: Vec::new(),
            },
        )
        .await
        .expect("producer contract must pass");

        let consumer_out = run_discovery_consumer_contract(
            &DiscoveryConsumerContractDeps {
                port: Arc::clone(&port_handle),
                fixture: Arc::clone(&fixture_handle),
            },
            DiscoveryConsumerContractParams {
                declaration: decl.member_declaration().clone(),
                seeder_map_chain_service: None,
                cases_per_accepted_form: 1,
            },
            DiscoveryConsumerContractPayload {
                idempotency_key: key,
                regression_cases: Vec::new(),
            },
        )
        .await
        .expect("consumer contract must pass");

        let port_out = run_discovery_port_contract(
            &DiscoveryPortContractDeps {
                port: port_handle,
                fixture: fixture_handle,
                harness: harness_handle,
            },
            DiscoveryPortContractParams {
                declaration: decl.member_declaration().clone(),
                seeder_map_chain_service: None,
                cases_per_accepted_form: 1,
            },
            DiscoveryPortContractPayload {
                idempotency_key: key,
                producer_regressions: Vec::new(),
                consumer_regressions: Vec::new(),
            },
        )
        .await
        .expect("port contract must pass");

        responder_guard.finish().await;
        let captured = capture_guard.finish();

        // Assert
        assert!(producer_out.cases_verified > 0);
        assert!(consumer_out.cases_verified > 0);
        assert!(port_out.total_cases_verified > 0);
        assert!(!captured.spans.is_empty());
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
        for event in &captured.events {
            for key_name in event.fields.keys() {
                assert!(
                    !key_name.contains("duration") && !key_name.contains("elapsed_ms"),
                    "captured event must not contain measured duration field `{key_name}`"
                );
            }
        }
    });
} // adapter_passes_discovery_producer_consumer_and_port_contract_runners
