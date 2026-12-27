//! Shared deterministic loopback-UDP KRPC responders, `ClockPortSubstitute` wiring helpers,
//! and `telemetry_capture::capture` verification utilities for [`super`] unit and contract tests.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides,
    ClockSubstituteServiceState, build_clock_port_substitute,
};
use discovery_port::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams,
    DiscoveryLocatorQueryForm, DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
};
use discovery_port::port::DiscoveryPortParams;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerEndpoint, MerkleStreamLocatorView,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
    SwarmLocatorView,
};
use telemetry_capture::capture::{ArmCaptureParams, CaptureGuard, CapturedTelemetry, arm};
use tokio::net::UdpSocket;

use crate::declaration::{
    DeclareDhtDiscoveryDepsOverrides, DeclareDhtDiscoveryParamsOverrides,
    DeclareDhtDiscoveryPayload, DhtDiscoveryDeclaration, build_declare_dht_discovery_deps,
    build_declare_dht_discovery_params, declare_dht_discovery,
};
use crate::settings::{
    DhtDiscoverySettingsOverrides, DhtUdpBindScope, build_dht_discovery_settings,
};

use super::DHT_DISCOVERY_TRACING_TARGET;

pub(super) fn block_on_current_thread<F: Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("current-thread tokio runtime with IO builds");
    runtime.block_on(future)
}

pub(super) fn arm_adapter_telemetry(max_records: usize) -> CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec![DHT_DISCOVERY_TRACING_TARGET.to_owned()],
        max_records,
    })
}

pub(super) fn assert_zero_measured_durations(captured: &CapturedTelemetry) {
    for span in &captured.spans {
        for key in span.fields.keys() {
            assert!(
                !key.contains("duration") && !key.contains("elapsed_millis"),
                "span field `{key}` must not report measured duration"
            );
        }
    }
    for event in &captured.events {
        for key in event.fields.keys() {
            assert!(
                !key.contains("duration") && !key.contains("elapsed_millis"),
                "event field `{key}` must not report measured duration"
            );
        }
    }
}

pub(super) fn build_scoped_declaration(
    overrides: DhtDiscoverySettingsOverrides,
) -> DhtDiscoveryDeclaration {
    let settings = build_dht_discovery_settings(overrides);
    declare_dht_discovery(
        &build_declare_dht_discovery_deps(DeclareDhtDiscoveryDepsOverrides::default()),
        build_declare_dht_discovery_params(DeclareDhtDiscoveryParamsOverrides::default()),
        DeclareDhtDiscoveryPayload::SettingsScoped(settings),
    )
    .expect("settings-scoped DHT discovery declaration succeeds")
    .declaration
}

pub(super) fn build_clock_for_declaration(
    declaration: &DhtDiscoveryDeclaration,
    auto_step_millis: u64,
    initial_service_state: ClockSubstituteServiceState,
) -> (CallClockDeps, ClockPortSubstitute) {
    let (scope, forms) = if declaration.max_retry_attempts() == 0 {
        (
            ClockAuthorityScope::MonotonicReadOnly,
            BTreeSet::from([ClockRequestForm::MonotonicSample]),
        )
    } else {
        let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
            base_delay_millis: declaration.retry_initial_backoff_millis(),
            max_ceiling_millis: declaration.retry_backoff_ceiling_millis(),
            max_attempts: u32::from(declaration.max_retry_attempts()),
        })
        .expect("declaration retry bounds admit RetryBackoffBounds");
        (
            ClockAuthorityScope::MonotonicReadAndWait,
            BTreeSet::from([
                ClockRequestForm::MonotonicSample,
                ClockRequestForm::RetryBackoffWait(retry_bounds),
            ]),
        )
    };
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: scope,
        accepted_request_forms: forms,
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("clock declaration succeeds");
    let sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        initial_service_state: Some(initial_service_state),
        auto_step_millis: Some(auto_step_millis),
        ..Default::default()
    });
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(sub.clone()),
                WiredClockMemberOverrides {
                    declaration: Some(clock_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    (deps, sub)
}

pub(super) fn build_bt_v1_query(
    root_byte: u8,
    btih_byte: u8,
    codec_kind: SwarmCodecKind,
) -> (MerkleRoot, DiscoveryLocatorQuery) {
    let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [root_byte; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid MerkleRoot");
    let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::RootOnly { object_root },
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih: [btih_byte; BTIH_V1_BYTE_LENGTH],
                magnet_uri: format!(
                    "magnet:?xt=urn:btih:{}",
                    format!("{btih_byte:02x}").repeat(BTIH_V1_BYTE_LENGTH)
                ),
            }),
        },
    })
    .expect("valid BitTorrentV1 SwarmLocatorProduct");
    let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind,
        },
        locators: vec![locator],
    })
    .expect("valid DiscoveryLocatorQuery");
    (object_root, query)
}

pub(super) fn build_merkle_native_query(
    root_byte: u8,
    codec_kind: SwarmCodecKind,
) -> (MerkleRoot, DiscoveryLocatorQuery) {
    let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [root_byte; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid MerkleRoot");
    let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind,
        },
        view: SwarmLocatorView {
            target: SwarmLocatorTargetView::RootOnly { object_root },
            addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
        },
    })
    .expect("valid MerkleStreamNative SwarmLocatorProduct");
    let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: DiscoveryLocatorQueryForm::RootOnly {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind,
        },
        locators: vec![locator],
    })
    .expect("valid DiscoveryLocatorQuery");
    (object_root, query)
}

pub(super) fn build_dht_port_params(
    output_codec_kind: SwarmCodecKind,
    max_candidates_per_source: usize,
) -> DiscoveryPortParams {
    DiscoveryPortParams {
        plan_params: DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
            configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
            admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            output_codec_kind,
            max_candidates_per_source,
            max_aggregated_candidates: max_candidates_per_source,
            minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
        })
        .expect("valid DiscoveryStagePlanParams"),
    }
}

pub(super) fn build_fresh_payload(query: DiscoveryLocatorQuery) -> DiscoveryInvocationPayload {
    DiscoveryInvocationPayload {
        idempotency_key: boundary_wrappers::idempotency_primitives::build_stage_idempotency_key(
            Default::default(),
        ),
        envelope: DiscoveryInvocationEnvelope::Fresh(query),
    }
}

/// Scripted reply mode for a deterministic loopback-UDP KRPC responder in `#[cfg(test)]`.
#[derive(Clone, Debug)]
pub(super) enum MockKrpcReplyMode {
    Peers(Vec<CandidatePeerEndpoint>),
    DelayedPeers {
        yield_count: usize,
        endpoints: Vec<CandidatePeerEndpoint>,
    },
    RemoteError,
    MalformedBencode,
    WrongTransactionId,
    InvalidCompactPeerPayload,
    OversizedDatagram(usize),
    Silent,
}

fn extract_krpc_tx_id(query_bytes: &[u8]) -> Option<[u8; 2]> {
    let needle = b"1:t2:";
    let pos = query_bytes
        .windows(needle.len())
        .position(|window| window == needle)?;
    let start = pos.checked_add(needle.len())?;
    let end = start.checked_add(2)?;
    let slice = query_bytes.get(start..end)?;
    Some([slice[0], slice[1]])
}

pub(super) fn encode_krpc_peers_reply(
    tx_id: [u8; 2],
    endpoints: &[CandidatePeerEndpoint],
) -> Vec<u8> {
    let mut v4_entries: Vec<[u8; 6]> = Vec::new();
    let mut v6_entries: Vec<[u8; 18]> = Vec::new();
    for endpoint in endpoints {
        match endpoint {
            CandidatePeerEndpoint::Ipv4(ep) => {
                let port = ep.port.to_be_bytes();
                v4_entries.push([
                    ep.octets[0],
                    ep.octets[1],
                    ep.octets[2],
                    ep.octets[3],
                    port[0],
                    port[1],
                ]);
            }
            CandidatePeerEndpoint::Ipv6(ep) => {
                let mut entry = [0_u8; 18];
                entry[..16].copy_from_slice(&ep.octets);
                entry[16..18].copy_from_slice(&ep.port.to_be_bytes());
                v6_entries.push(entry);
            }
            CandidatePeerEndpoint::OverlayRelay(_) => {}
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"d1:rd2:id20:01234567890123456789");
    if !v4_entries.is_empty() {
        out.extend_from_slice(b"6:valuesl");
        for entry in &v4_entries {
            out.extend_from_slice(b"6:");
            out.extend_from_slice(entry);
        }
        out.push(b'e');
    }
    if !v6_entries.is_empty() {
        out.extend_from_slice(b"7:values6l");
        for entry in &v6_entries {
            out.extend_from_slice(b"18:");
            out.extend_from_slice(entry);
        }
        out.push(b'e');
    }
    out.extend_from_slice(b"e1:t2:");
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(b"1:y1:re");
    out
}

fn encode_krpc_reply_for_mode(mode: &MockKrpcReplyMode, tx_id: [u8; 2]) -> Option<Vec<u8>> {
    match mode {
        MockKrpcReplyMode::Peers(endpoints) | MockKrpcReplyMode::DelayedPeers { endpoints, .. } => {
            Some(encode_krpc_peers_reply(tx_id, endpoints))
        }
        MockKrpcReplyMode::RemoteError => {
            let mut out = Vec::new();
            out.extend_from_slice(b"d1:eli202e11:unavailablee1:t2:");
            out.extend_from_slice(&tx_id);
            out.extend_from_slice(b"1:y1:ee");
            Some(out)
        }
        MockKrpcReplyMode::MalformedBencode => Some(b"not-valid-bencode".to_vec()),
        MockKrpcReplyMode::WrongTransactionId => {
            let bad_tx = [tx_id[0].wrapping_add(1), tx_id[1].wrapping_add(1)];
            Some(encode_krpc_peers_reply(bad_tx, &[]))
        }
        MockKrpcReplyMode::InvalidCompactPeerPayload => {
            let mut out = Vec::new();
            out.extend_from_slice(b"d1:rd2:id20:012345678901234567896:valuesl5:12345ee1:t2:");
            out.extend_from_slice(&tx_id);
            out.extend_from_slice(b"1:y1:re");
            Some(out)
        }
        MockKrpcReplyMode::OversizedDatagram(len) => Some(vec![b'x'; *len]),
        MockKrpcReplyMode::Silent => None,
    }
}

pub(super) struct LoopbackKrpcServer {
    pub(super) addr: SocketAddr,
    pub(super) mode: Arc<Mutex<MockKrpcReplyMode>>,
    pub(super) one_shot_modes: Arc<Mutex<VecDeque<MockKrpcReplyMode>>>,
    pub(super) received_queries: Arc<Mutex<usize>>,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackKrpcServer {
    pub(super) async fn spawn(initial_mode: MockKrpcReplyMode) -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("loopback mock KRPC UDP socket binds");
        let addr = socket.local_addr().expect("mock KRPC local_addr");
        let mode = Arc::new(Mutex::new(initial_mode));
        let one_shot_modes = Arc::new(Mutex::new(VecDeque::new()));
        let received_queries = Arc::new(Mutex::new(0_usize));
        let mode_clone = Arc::clone(&mode);
        let one_shot_clone = Arc::clone(&one_shot_modes);
        let received_clone = Arc::clone(&received_queries);
        let task = tokio::spawn(async move {
            let mut buf = [0_u8; 2_048];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                if let Ok(mut count) = received_clone.lock() {
                    *count = count.saturating_add(1);
                }
                let tx_id = extract_krpc_tx_id(&buf[..len]).unwrap_or([0_u8, 0_u8]);
                let scripted = one_shot_clone
                    .lock()
                    .ok()
                    .and_then(|mut queue| queue.pop_front());
                let current_mode = scripted.unwrap_or_else(|| {
                    mode_clone
                        .lock()
                        .map(|guard| guard.clone())
                        .unwrap_or(MockKrpcReplyMode::Silent)
                });
                if let MockKrpcReplyMode::DelayedPeers { yield_count, .. } = &current_mode {
                    for _ in 0..*yield_count {
                        tokio::task::yield_now().await;
                    }
                }
                if let Some(reply) = encode_krpc_reply_for_mode(&current_mode, tx_id) {
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        });
        Self {
            addr,
            mode,
            one_shot_modes,
            received_queries,
            task,
        }
    }

    pub(super) fn set_mode(&self, next_mode: MockKrpcReplyMode) {
        if let Ok(mut guard) = self.mode.lock() {
            *guard = next_mode;
        }
    }

    pub(super) fn received_query_count(&self) -> usize {
        self.received_queries
            .lock()
            .map(|guard| *guard)
            .unwrap_or(0)
    }
}

impl Drop for LoopbackKrpcServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn loopback_only_settings_overrides() -> DhtDiscoverySettingsOverrides {
    DhtDiscoverySettingsOverrides {
        udp_bind_scope: Some(DhtUdpBindScope::LoopbackOnly),
        ..Default::default()
    }
}
