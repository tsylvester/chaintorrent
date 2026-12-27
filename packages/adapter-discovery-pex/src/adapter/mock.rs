//! Reusable `test-support` builders, production-signature function mock, controllable in-memory
//! [`StubPexExchangeTransport`], and [`PexDiscoveryContractFixture`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;
use discovery_port::call::{
    IDiscoveryContractFixture, SeedDiscoveryContractQueryParams, SeedDiscoveryContractQueryPayload,
    SeedDiscoveryContractQueryReturn, SeedDiscoveryContractQuerySuccessReturn,
};
use discovery_port::port_substitute::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryOuterEdgeFault, DiscoveryPortContractScenario, IDiscoveryPortContractHarness,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, CandidatePeerEndpoint, Ipv4PeerEndpoint, SwarmLocatorPayloadView,
};

use crate::error::{
    PexCallDeadlineExceededErrorParams, PexDiscoveryError, PexProtocolFramingErrorParams,
    PexProtocolRefusalReason, PexSocketFailureClass, PexSocketOperationKind,
    PexSocketTransportErrorParams, PexTargetRefusalReason, PexUnsupportedTargetErrorParams,
};
use crate::settings::{
    DEFAULT_MAX_PEER_FAN_OUT, DEFAULT_MAX_PEX_MESSAGE_BYTES, PexDiscoverySettings,
};

use super::interface::{
    BEP10_EXTENDED_MESSAGE_ID, DecodeUtPexMessageDeps, DecodeUtPexMessageParams,
    DecodeUtPexMessagePayload, DecodeUtPexMessageReturn, IPexExchangeTransport,
    PexDiscoveryAdapter, PexDiscoveryAdapterConstructorParams, PexExchangeRoundFuture,
    PexExchangeRoundOutput, PexExchangeRoundParams, PexExchangeRoundPayload,
    PexExchangeRoundReturn, PexExchangeTransportHandle, TokioPexExchangeTransportParams,
};

const DEFAULT_UT_PEX_EXTENSION_ID: u8 = 1_u8;
const DEFAULT_TEST_BTIH: [u8; BTIH_V1_BYTE_LENGTH] = [0xA5_u8; BTIH_V1_BYTE_LENGTH];
const DEFAULT_REMAINING_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Encodes `endpoints` into a canonical BEP-10/BEP-11 `ut_pex` frame (`[20, 1]` + bencode dict).
///
/// IPv4 endpoints are packed into `"added"` (`6` bytes each) and IPv6 endpoints are packed into
/// `"added6"` (`18` bytes each); non-IP overlay relays are omitted because BEP-11 carries only
/// compact IPv4 and IPv6 socket endpoints.
#[must_use]
pub fn encode_ut_pex_frame(endpoints: &[CandidatePeerEndpoint]) -> Vec<u8> {
    let mut added_v4 = Vec::new();
    let mut added_v6 = Vec::new();
    for endpoint in endpoints {
        match endpoint {
            CandidatePeerEndpoint::Ipv4(v4) => {
                added_v4.extend_from_slice(&v4.octets);
                added_v4.extend_from_slice(&v4.port.to_be_bytes());
            }
            CandidatePeerEndpoint::Ipv6(v6) => {
                added_v6.extend_from_slice(&v6.octets);
                added_v6.extend_from_slice(&v6.port.to_be_bytes());
            }
            CandidatePeerEndpoint::OverlayRelay(_) => {}
        }
    }

    let mut frame = vec![BEP10_EXTENDED_MESSAGE_ID, DEFAULT_UT_PEX_EXTENSION_ID, b'd'];
    if !added_v4.is_empty() {
        frame.extend_from_slice(b"5:added");
        frame.extend_from_slice(added_v4.len().to_string().as_bytes());
        frame.push(b':');
        frame.extend_from_slice(&added_v4);
    }
    if !added_v6.is_empty() {
        frame.extend_from_slice(b"6:added6");
        frame.extend_from_slice(added_v6.len().to_string().as_bytes());
        frame.push(b':');
        frame.extend_from_slice(&added_v6);
    }
    frame.push(b'e');
    frame
}

/// Optional field overrides for [`build_decode_ut_pex_message_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeUtPexMessageDepsOverrides {}

/// Builds [`DecodeUtPexMessageDeps`] with documented defaults.
#[must_use]
pub const fn build_decode_ut_pex_message_deps(
    _overrides: DecodeUtPexMessageDepsOverrides,
) -> DecodeUtPexMessageDeps {
    DecodeUtPexMessageDeps {}
}

/// Optional field overrides for [`build_decode_ut_pex_message_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeUtPexMessageParamsOverrides {
    /// Optional replacement `max_pex_message_bytes` ceiling.
    pub max_pex_message_bytes: Option<u16>,
}

/// Builds [`DecodeUtPexMessageParams`] defaulting to [`DEFAULT_MAX_PEX_MESSAGE_BYTES`].
#[must_use]
pub const fn build_decode_ut_pex_message_params(
    overrides: DecodeUtPexMessageParamsOverrides,
) -> DecodeUtPexMessageParams {
    DecodeUtPexMessageParams {
        max_pex_message_bytes: match overrides.max_pex_message_bytes {
            Some(value) => value,
            None => DEFAULT_MAX_PEX_MESSAGE_BYTES,
        },
    }
}

/// Optional field overrides for [`build_pex_exchange_round_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexExchangeRoundParamsOverrides {
    /// Optional replacement `max_peer_fan_out`.
    pub max_peer_fan_out: Option<u8>,
    /// Optional replacement `max_pex_message_bytes`.
    pub max_pex_message_bytes: Option<u16>,
    /// Optional replacement `round_index`.
    pub round_index: Option<u8>,
    /// Optional replacement `remaining_deadline_millis`.
    pub remaining_deadline_millis: Option<u64>,
}

/// Builds [`PexExchangeRoundParams`] with documented defaults.
#[must_use]
pub const fn build_pex_exchange_round_params(
    overrides: PexExchangeRoundParamsOverrides,
) -> PexExchangeRoundParams {
    PexExchangeRoundParams {
        max_peer_fan_out: match overrides.max_peer_fan_out {
            Some(value) => value,
            None => DEFAULT_MAX_PEER_FAN_OUT,
        },
        max_pex_message_bytes: match overrides.max_pex_message_bytes {
            Some(value) => value,
            None => DEFAULT_MAX_PEX_MESSAGE_BYTES,
        },
        round_index: match overrides.round_index {
            Some(value) => value,
            None => 0_u8,
        },
        remaining_deadline_millis: match overrides.remaining_deadline_millis {
            Some(value) => value,
            None => DEFAULT_REMAINING_DEADLINE_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_pex_exchange_round_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexExchangeRoundPayloadOverrides {
    /// Optional replacement `20`-byte SHA-1 BitTorrent v1 infohash.
    pub btih: Option<[u8; BTIH_V1_BYTE_LENGTH]>,
}

/// Builds [`PexExchangeRoundPayload`] with a deterministic non-zero `btih`.
#[must_use]
pub const fn build_pex_exchange_round_payload(
    overrides: PexExchangeRoundPayloadOverrides,
) -> PexExchangeRoundPayload {
    PexExchangeRoundPayload {
        btih: match overrides.btih {
            Some(value) => value,
            None => DEFAULT_TEST_BTIH,
        },
    }
}

/// Optional field overrides for [`build_pex_exchange_round_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PexExchangeRoundOutputOverrides {
    /// Optional replacement raw BEP-11 `ut_pex` frames.
    pub raw_frames: Option<Vec<Vec<u8>>>,
    /// Optional replacement contacted partner count.
    pub contacted_partner_count: Option<u8>,
}

/// Builds [`PexExchangeRoundOutput`] defaulting to one valid IPv4 peer frame and `1` partner.
#[must_use]
pub fn build_pex_exchange_round_output(
    overrides: PexExchangeRoundOutputOverrides,
) -> PexExchangeRoundOutput {
    let default_endpoint = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
        octets: [1, 1, 1, 1],
        port: 6_881,
    });
    PexExchangeRoundOutput {
        raw_frames: overrides
            .raw_frames
            .unwrap_or_else(|| vec![encode_ut_pex_frame(&[default_endpoint])]),
        contacted_partner_count: overrides.contacted_partner_count.unwrap_or(1_u8),
    }
}

/// Optional field overrides for [`build_tokio_pex_exchange_transport_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokioPexExchangeTransportParamsOverrides {
    /// Optional replacement seed-peer socket address list.
    pub seed_peers: Option<Vec<SocketAddr>>,
}

/// Builds [`TokioPexExchangeTransportParams`] defaulting to zero seed peers.
#[must_use]
pub fn build_tokio_pex_exchange_transport_params(
    overrides: TokioPexExchangeTransportParamsOverrides,
) -> TokioPexExchangeTransportParams {
    TokioPexExchangeTransportParams {
        seed_peers: overrides.seed_peers.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pex_discovery_adapter_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoveryAdapterConstructorParamsOverrides {
    /// Optional replacement admitted [`PexDiscoverySettings`].
    pub settings: Option<PexDiscoverySettings>,
    /// Optional replacement [`ClockIdentifier`].
    pub clock_identifier: Option<ClockIdentifier>,
}

/// Builds [`PexDiscoveryAdapterConstructorParams`] taking handed `clock_deps` and
/// `exchange_transport` ahead of `overrides`.
#[must_use]
pub fn build_pex_discovery_adapter_constructor_params(
    clock_deps: CallClockDeps,
    exchange_transport: PexExchangeTransportHandle,
    overrides: PexDiscoveryAdapterConstructorParamsOverrides,
) -> PexDiscoveryAdapterConstructorParams {
    PexDiscoveryAdapterConstructorParams {
        settings: overrides
            .settings
            .unwrap_or_else(PexDiscoverySettings::defaults),
        clock_identifier: overrides
            .clock_identifier
            .unwrap_or(ClockIdentifier::OsClock),
        clock_deps,
        exchange_transport,
    }
}

/// Optional field overrides for [`build_pex_discovery_adapter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexDiscoveryAdapterOverrides {
    /// Optional replacement admitted [`PexDiscoverySettings`].
    pub settings: Option<PexDiscoverySettings>,
    /// Optional replacement [`ClockIdentifier`].
    pub clock_identifier: Option<ClockIdentifier>,
}

/// Builds a constructed [`PexDiscoveryAdapter`] via [`PexDiscoveryAdapter::try_new`] taking handed
/// `clock_deps` and `exchange_transport` ahead of `overrides`.
#[must_use]
pub fn build_pex_discovery_adapter(
    clock_deps: CallClockDeps,
    exchange_transport: PexExchangeTransportHandle,
    overrides: PexDiscoveryAdapterOverrides,
) -> PexDiscoveryAdapter {
    PexDiscoveryAdapter::try_new(build_pex_discovery_adapter_constructor_params(
        clock_deps,
        exchange_transport,
        PexDiscoveryAdapterConstructorParamsOverrides {
            settings: overrides.settings,
            clock_identifier: overrides.clock_identifier,
        },
    ))
    .expect("built PexDiscoveryAdapterConstructorParams satisfy clock wiring and acceptance")
}

/// Production-signature function mock matching [`super::DecodeUtPexMessageFn`].
pub fn mock_decode_ut_pex_message(
    _deps: &DecodeUtPexMessageDeps,
    _params: DecodeUtPexMessageParams,
    _payload: DecodeUtPexMessagePayload<'_>,
) -> DecodeUtPexMessageReturn {
    Ok(vec![CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
        octets: [1, 1, 1, 1],
        port: 6_881,
    })])
}

/// Recorded invocation entry captured by [`StubPexExchangeTransport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StubPexExchangeCallRecord {
    /// Captured per-round bounds.
    pub params: PexExchangeRoundParams,
    /// Captured swarm infohash payload.
    pub payload: PexExchangeRoundPayload,
}

#[derive(Debug)]
enum StubPexExchangeMode {
    ReturnOutput(PexExchangeRoundOutput),
    Fault(DiscoveryOuterEdgeFault),
}

#[derive(Debug)]
struct StubPexExchangeState {
    default_mode: StubPexExchangeMode,
    btih_outputs: BTreeMap<[u8; BTIH_V1_BYTE_LENGTH], PexExchangeRoundOutput>,
    last_announced_root: Option<MerkleRoot>,
    scripted_outcomes: VecDeque<PexExchangeRoundReturn>,
    recorded_calls: Vec<StubPexExchangeCallRecord>,
}

/// Shared interior controller for [`StubPexExchangeTransport`] and [`PexDiscoveryContractFixture`].
#[derive(Clone, Debug)]
pub struct StubPexExchangeController {
    state: Arc<Mutex<StubPexExchangeState>>,
}

impl StubPexExchangeController {
    /// Creates a controller returning empty rounds until configured or scripted.
    #[must_use]
    pub fn new_empty() -> Self {
        Self {
            state: Arc::new(Mutex::new(StubPexExchangeState {
                default_mode: StubPexExchangeMode::ReturnOutput(PexExchangeRoundOutput {
                    raw_frames: Vec::new(),
                    contacted_partner_count: 0,
                }),
                btih_outputs: BTreeMap::new(),
                last_announced_root: None,
                scripted_outcomes: VecDeque::new(),
                recorded_calls: Vec::new(),
            })),
        }
    }

    /// Creates a controller returning a single BEP-11 frame carrying `endpoints` on round `0` and
    /// empty frames on subsequent rounds.
    #[must_use]
    pub fn with_default_output(output: PexExchangeRoundOutput) -> Self {
        Self {
            state: Arc::new(Mutex::new(StubPexExchangeState {
                default_mode: StubPexExchangeMode::ReturnOutput(output),
                btih_outputs: BTreeMap::new(),
                last_announced_root: None,
                scripted_outcomes: VecDeque::new(),
                recorded_calls: Vec::new(),
            })),
        }
    }

    /// Replaces the default steady-state round output.
    pub fn set_default_output(&self, output: PexExchangeRoundOutput) {
        let mut guard = self.state.lock().expect("stub pex state lock");
        guard.default_mode = StubPexExchangeMode::ReturnOutput(output);
    }

    /// Sets a per-swarm round output keyed by `btih` and records the announced [`MerkleRoot`].
    pub fn set_announced_swarm(
        &self,
        object_root: MerkleRoot,
        btih: Option<[u8; BTIH_V1_BYTE_LENGTH]>,
        output: PexExchangeRoundOutput,
    ) {
        let mut guard = self.state.lock().expect("stub pex state lock");
        guard.last_announced_root = Some(object_root);
        if let Some(key) = btih {
            guard.btih_outputs.insert(key, output);
        } else {
            guard.default_mode = StubPexExchangeMode::ReturnOutput(output);
        }
    }

    /// Configures an empty-swarm scenario for `object_root`, preserving any distinct previously
    /// announced swarm for subsequent idempotent retry checks.
    pub fn set_empty_swarm(
        &self,
        object_root: MerkleRoot,
        btih: Option<[u8; BTIH_V1_BYTE_LENGTH]>,
    ) {
        let empty = PexExchangeRoundOutput {
            raw_frames: Vec::new(),
            contacted_partner_count: 0,
        };
        let mut guard = self.state.lock().expect("stub pex state lock");
        if let Some(key) = btih {
            guard.btih_outputs.insert(key, empty);
        } else if guard
            .last_announced_root
            .is_some_and(|announced| announced != object_root)
        {
            guard.scripted_outcomes.push_back(Ok(empty));
        } else {
            guard.btih_outputs.clear();
            guard.last_announced_root = None;
            guard.default_mode = StubPexExchangeMode::ReturnOutput(empty);
        }
    }

    /// Clears all per-swarm outputs and resets the steady-state mode to empty operational rounds.
    pub fn reset_available(&self) {
        let mut guard = self.state.lock().expect("stub pex state lock");
        guard.btih_outputs.clear();
        guard.last_announced_root = None;
        guard.scripted_outcomes.clear();
        guard.default_mode = StubPexExchangeMode::ReturnOutput(PexExchangeRoundOutput {
            raw_frames: Vec::new(),
            contacted_partner_count: 0,
        });
    }

    /// Latches a persistent outer-edge fault mode for port-contract fault verification.
    pub fn set_outer_edge_fault(&self, fault: DiscoveryOuterEdgeFault) {
        let mut guard = self.state.lock().expect("stub pex state lock");
        guard.default_mode = StubPexExchangeMode::Fault(fault);
    }

    /// Appends one scripted per-round outcome to the FIFO queue.
    pub fn push_scripted_outcome(&self, outcome: PexExchangeRoundReturn) {
        let mut guard = self.state.lock().expect("stub pex state lock");
        guard.scripted_outcomes.push_back(outcome);
    }

    /// Returns a snapshot of all recorded [`StubPexExchangeCallRecord`] calls.
    #[must_use]
    pub fn recorded_calls(&self) -> Vec<StubPexExchangeCallRecord> {
        let guard = self.state.lock().expect("stub pex state lock");
        guard.recorded_calls.clone()
    }

    /// Builds a [`StubPexExchangeTransport`] wired to this controller.
    #[must_use]
    pub fn into_transport(&self) -> StubPexExchangeTransport {
        StubPexExchangeTransport {
            controller: self.clone(),
        }
    }

    /// Builds a [`PexDiscoveryContractFixture`] wired to this controller.
    #[must_use]
    pub fn into_contract_fixture(&self) -> PexDiscoveryContractFixture {
        PexDiscoveryContractFixture {
            controller: self.clone(),
        }
    }
}

/// Controllable in-memory [`IPexExchangeTransport`] substitute for deterministic unit, retry,
/// deadline, telemetry, and contract tests.
#[derive(Clone, Debug)]
pub struct StubPexExchangeTransport {
    controller: StubPexExchangeController,
}

impl StubPexExchangeTransport {
    /// Creates a new [`StubPexExchangeTransport`] alongside its [`StubPexExchangeController`].
    #[must_use]
    pub fn with_controller(
        default_output: PexExchangeRoundOutput,
    ) -> (Self, StubPexExchangeController) {
        let controller = StubPexExchangeController::with_default_output(default_output);
        let transport = controller.into_transport();
        (transport, controller)
    }
}

fn map_outer_edge_fault(fault: DiscoveryOuterEdgeFault) -> PexDiscoveryError {
    match fault {
        DiscoveryOuterEdgeFault::TransportUnavailable => {
            PexDiscoveryError::socket_transport(PexSocketTransportErrorParams {
                operation: PexSocketOperationKind::Connect,
                failure_class: PexSocketFailureClass::NetworkUnreachable,
            })
        }
        DiscoveryOuterEdgeFault::RequestDeadlineElapsed => {
            PexDiscoveryError::call_deadline_exceeded(PexCallDeadlineExceededErrorParams {
                deadline_millis: 5_000,
            })
        }
        DiscoveryOuterEdgeFault::RemoteTargetRefusal => {
            PexDiscoveryError::unsupported_target(PexUnsupportedTargetErrorParams {
                reason: PexTargetRefusalReason::NoAdmittedSeedPeers,
            })
        }
        DiscoveryOuterEdgeFault::RemoteProtocolCorruption => {
            PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams {
                reason: PexProtocolRefusalReason::MalformedBencode,
                observed_byte_length: Some(4),
            })
        }
    }
}

impl IPexExchangeTransport for StubPexExchangeTransport {
    fn exchange_round<'a>(
        &'a self,
        params: PexExchangeRoundParams,
        payload: PexExchangeRoundPayload,
    ) -> PexExchangeRoundFuture<'a> {
        let outcome = {
            let mut guard = self.controller.state.lock().expect("stub pex state lock");
            guard
                .recorded_calls
                .push(StubPexExchangeCallRecord { params, payload });
            if let Some(scripted) = guard.scripted_outcomes.pop_front() {
                scripted
            } else {
                match &guard.default_mode {
                    StubPexExchangeMode::ReturnOutput(default_output) => {
                        if params.round_index == 0 {
                            let selected = guard
                                .btih_outputs
                                .get(&payload.btih)
                                .cloned()
                                .unwrap_or_else(|| default_output.clone());
                            Ok(selected)
                        } else {
                            Ok(PexExchangeRoundOutput {
                                raw_frames: Vec::new(),
                                contacted_partner_count: 0,
                            })
                        }
                    }
                    StubPexExchangeMode::Fault(fault) => Err(map_outer_edge_fault(*fault)),
                }
            }
        };
        Box::pin(std::future::ready(outcome))
    }
}

/// [`IDiscoveryContractFixture`] and [`IDiscoveryPortContractHarness`] implementation driving
/// [`StubPexExchangeTransport`] during `discovery-port` producer, consumer, and port-contract runs.
#[derive(Clone, Debug)]
pub struct PexDiscoveryContractFixture {
    controller: StubPexExchangeController,
}

impl IDiscoveryContractFixture for PexDiscoveryContractFixture {
    fn seed_query(
        &self,
        _params: SeedDiscoveryContractQueryParams,
        payload: SeedDiscoveryContractQueryPayload,
    ) -> SeedDiscoveryContractQueryReturn {
        match payload.seed_query {
            Some(_) => {
                let default_peer = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                    octets: [1, 1, 1, 1],
                    port: 6_881,
                });
                self.controller.set_default_output(PexExchangeRoundOutput {
                    raw_frames: vec![encode_ut_pex_frame(&[default_peer])],
                    contacted_partner_count: 1,
                });
                Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: true })
            }
            None => Ok(SeedDiscoveryContractQuerySuccessReturn { seeded: false }),
        }
    }
}

impl IDiscoveryPortContractHarness for PexDiscoveryContractFixture {
    fn apply_scenario(
        &self,
        _params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn {
        let seed_btih =
            payload
                .seed_query
                .as_ref()
                .and_then(|sq| match &sq.primary_locator_view.addressing {
                    SwarmLocatorPayloadView::BitTorrentV1(v1) => Some(v1.btih),
                    SwarmLocatorPayloadView::MerkleStreamNative(_) => None,
                });
        match payload.scenario {
            DiscoveryPortContractScenario::ResetAvailable => {
                self.controller.reset_available();
            }
            DiscoveryPortContractScenario::EmptySwarm { object_root } => {
                self.controller.set_empty_swarm(object_root, seed_btih);
            }
            DiscoveryPortContractScenario::AnnouncedSwarm {
                object_root,
                endpoints,
            } => {
                let output = PexExchangeRoundOutput {
                    raw_frames: vec![encode_ut_pex_frame(endpoints.endpoints())],
                    contacted_partner_count: 1,
                };
                self.controller
                    .set_announced_swarm(object_root, seed_btih, output);
            }
            DiscoveryPortContractScenario::OuterEdgeFault(fault) => {
                self.controller.set_outer_edge_fault(fault);
            }
        }
        Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
    }
}
