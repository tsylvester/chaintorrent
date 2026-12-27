//! Private `librqbit` `9.0.1` `chaintorrent-overlay` three-hook integration boundary,
//! deterministic BitTorrent v1 metainfo/BTIH derivation, root-keyed independent per-object
//! torrent store, and bounded candidate-peer injection for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

use librqbit::{
    ListenerMode, ListenerOptions, PieceVerificationContext, PieceVerificationError, PieceVerifier,
    SessionOptions,
};
use protocol_products::merkle_commitment::{
    MAX_VERIFIED_SLICE_BYTES, MerkleObjectRole, MerkleRoot, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::PieceIndex;
use protocol_products::swarm_locators::{
    CandidatePeerProduct, SwarmLocatorForm, SwarmLocatorProduct,
};
use transport_port::declaration::{SwarmObjectTarget, VerifiedTransportPiece};

use crate::error::{
    RqbitEngineDiagnosticSummary, RqbitEngineFaultKind, RqbitEngineFaultParams, RqbitTransportError,
};
use crate::settings::{ListenInterfaceScope, ListenPortPolicy, RqbitTransportSettings};

#[cfg(test)]
use super::metainfo::metadata_fault;
use super::metainfo::{
    LocatorDedupKey, derive_bittorrent_v1_locator_for_target, extract_peer_socket_addr,
    locator_dedup_key,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct SwarmObjectKey {
    pub(super) object_role: MerkleObjectRole,
    pub(super) object_root: MerkleRoot,
    pub(super) total_byte_length: u64,
    pub(super) piece_size_bytes: u32,
    pub(super) piece_count: u64,
}

impl SwarmObjectKey {
    pub(super) fn from_target(target: &SwarmObjectTarget) -> Self {
        Self {
            object_role: target.form().object_kind.merkle_object_role(),
            object_root: target.decoded_root(),
            total_byte_length: target.total_byte_length(),
            piece_size_bytes: target.piece_size_bytes(),
            piece_count: target.piece_count(),
        }
    }
}

struct RqbitOverlayPieceVerifier {
    max_piece_bytes: u32,
}

impl PieceVerifier for RqbitOverlayPieceVerifier {
    fn verify_piece(
        &self,
        ctx: &PieceVerificationContext<'_>,
    ) -> Result<(), PieceVerificationError> {
        let piece_len = ctx.piece_length();
        if piece_len > self.max_piece_bytes {
            return Err(PieceVerificationError::rejected(
                "piece_length_exceeds_verified_slice_ceiling",
            ));
        }
        let mut buf = vec![0_u8; usize::try_from(piece_len).unwrap_or(0)];
        ctx.read_piece(&mut buf)?;
        Ok(())
    }
}

struct ManagedSwarmTorrent {
    registered_locators: Vec<SwarmLocatorProduct>,
    locator_keys: BTreeSet<LocatorDedupKey>,
    staged_empty_root_leaf: Option<MerkleVerifiedSliceProduct>,
    staged_pieces: BTreeMap<PieceIndex, VerifiedTransportPiece>,
    locally_verified_pieces: BTreeSet<PieceIndex>,
    injected_peers: BTreeSet<SocketAddr>,
}

impl ManagedSwarmTorrent {
    fn new() -> Self {
        Self {
            registered_locators: Vec::new(),
            locator_keys: BTreeSet::new(),
            staged_empty_root_leaf: None,
            staged_pieces: BTreeMap::new(),
            locally_verified_pieces: BTreeSet::new(),
            injected_peers: BTreeSet::new(),
        }
    }
}

pub(super) struct PeerBoundReport {
    pub(super) per_object_cap_reached: bool,
    pub(super) total_cap_reached: bool,
    pub(super) attempted_peers: usize,
}

pub(super) enum EmptyLeafFetchOutcome {
    Found {
        active_locator: SwarmLocatorProduct,
        root_leaf_slice: MerkleVerifiedSliceProduct,
    },
    Missing,
}

pub(super) enum PiecesFetchOutcome {
    Complete {
        active_locator: SwarmLocatorProduct,
        pieces: Vec<VerifiedTransportPiece>,
    },
    Incomplete {
        verified_prefix_count: u64,
        next_missing_piece_index: PieceIndex,
    },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EngineTestFault {
    None,
    ForceTranslateMetadataFailure,
    ForceStageEngineInterruption,
    CorruptAcquiredPiece { piece_index: Option<u64> },
    DisconnectAfterVerifiedPieces { verified_before_disconnect: usize },
    ContractStreamingBeyondOutboardCeiling,
}

pub(super) struct RqbitSessionEngine {
    _listen_socket: Option<TcpListener>,
    _listen_addr: Option<SocketAddr>,
    _session_options: SessionOptions,
    torrents: Mutex<BTreeMap<SwarmObjectKey, ManagedSwarmTorrent>>,
    #[cfg(test)]
    test_fault: Mutex<EngineTestFault>,
}

fn bind_addr_for_settings(settings: &RqbitTransportSettings) -> SocketAddr {
    let ip = match settings.listen_interface() {
        ListenInterfaceScope::LoopbackOnly => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ListenInterfaceScope::AllInterfaces | ListenInterfaceScope::UnspecifiedV4 => {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        ListenInterfaceScope::UnspecifiedV6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let port = match settings.listen_port() {
        ListenPortPolicy::RandomEphemeral => 0_u16,
        ListenPortPolicy::FixedPort { port } => port,
    };
    SocketAddr::new(ip, port)
}

fn build_session_options(
    settings: &RqbitTransportSettings,
    listen_addr: SocketAddr,
) -> SessionOptions {
    let verifier: Arc<dyn PieceVerifier> = Arc::new(RqbitOverlayPieceVerifier {
        max_piece_bytes: u32::try_from(MAX_VERIFIED_SLICE_BYTES).unwrap_or(u32::MAX),
    });
    SessionOptions {
        dht: None,
        disable_trackers: true,
        disable_local_service_discovery: true,
        fastresume: false,
        persistence: None,
        peer_limit: Some(usize::from(settings.max_peer_connections_per_object())),
        default_piece_verifier: Some(verifier),
        listen: Some(ListenerOptions {
            mode: ListenerMode::TcpAndUtp,
            listen_addr,
            enable_upnp_port_forwarding: settings.enable_upnp_port_mapping(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

impl RqbitSessionEngine {
    pub(super) fn initialize(
        settings: &RqbitTransportSettings,
    ) -> Result<Self, RqbitTransportError> {
        let requested_addr = bind_addr_for_settings(settings);
        let listener = TcpListener::bind(requested_addr).map_err(|_| {
            RqbitTransportError::from_engine_fault(RqbitEngineFaultParams {
                operation_kind: None,
                fault: RqbitEngineFaultKind::BindPortRefused,
                summary: RqbitEngineDiagnosticSummary::from_static_fault(
                    RqbitEngineFaultKind::BindPortRefused,
                ),
            })
        })?;
        let bound_addr = listener.local_addr().map_err(|_| {
            RqbitTransportError::from_engine_fault(RqbitEngineFaultParams {
                operation_kind: None,
                fault: RqbitEngineFaultKind::SessionUnavailable,
                summary: RqbitEngineDiagnosticSummary::from_static_fault(
                    RqbitEngineFaultKind::SessionUnavailable,
                ),
            })
        })?;
        let session_options = build_session_options(settings, bound_addr);
        Ok(Self {
            _listen_socket: Some(listener),
            _listen_addr: Some(bound_addr),
            _session_options: session_options,
            torrents: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            test_fault: Mutex::new(EngineTestFault::None),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn from_built_settings(settings: &RqbitTransportSettings) -> Self {
        let addr = bind_addr_for_settings(settings);
        let session_options = build_session_options(settings, addr);
        Self {
            _listen_socket: None,
            _listen_addr: Some(addr),
            _session_options: session_options,
            torrents: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            test_fault: Mutex::new(EngineTestFault::None),
        }
    }

    #[cfg(test)]
    pub(super) fn set_test_fault(&self, fault: EngineTestFault) {
        let mut guard = self
            .test_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = fault;
    }

    #[cfg(test)]
    pub(super) fn current_test_fault(&self) -> EngineTestFault {
        let guard = self
            .test_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard
    }

    pub(super) fn derive_bittorrent_v1_locator(
        &self,
        target: &SwarmObjectTarget,
        expected_locator_form: SwarmLocatorForm,
    ) -> Result<SwarmLocatorProduct, RqbitTransportError> {
        #[cfg(test)]
        if matches!(
            self.current_test_fault(),
            EngineTestFault::ForceTranslateMetadataFailure
        ) {
            return Err(metadata_fault());
        }

        derive_bittorrent_v1_locator_for_target(target, expected_locator_form)
    }

    pub(super) fn inject_candidate_peers(
        &self,
        key: &SwarmObjectKey,
        candidate_peers: &[CandidatePeerProduct],
        settings: &RqbitTransportSettings,
    ) -> PeerBoundReport {
        let mut guard = self
            .torrents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut total_existing: usize = guard
            .values()
            .map(|t| t.injected_peers.len())
            .fold(0_usize, usize::saturating_add);
        let torrent = guard.entry(*key).or_insert_with(ManagedSwarmTorrent::new);
        let max_per_object = usize::from(settings.max_peer_connections_per_object());
        let max_total = usize::from(settings.max_total_peer_connections());
        let mut per_object_cap_reached = false;
        let mut total_cap_reached = false;

        for peer in candidate_peers {
            let Some(addr) = extract_peer_socket_addr(peer) else {
                continue;
            };
            if torrent.injected_peers.contains(&addr) {
                continue;
            }
            if torrent.injected_peers.len() >= max_per_object {
                per_object_cap_reached = true;
                break;
            }
            if total_existing >= max_total {
                total_cap_reached = true;
                break;
            }
            torrent.injected_peers.insert(addr);
            total_existing = total_existing.saturating_add(1);
        }

        PeerBoundReport {
            per_object_cap_reached,
            total_cap_reached,
            attempted_peers: candidate_peers.len(),
        }
    }

    pub(super) fn stage_verified_empty_leaf(
        &self,
        key: &SwarmObjectKey,
        locators: &[SwarmLocatorProduct],
        root_leaf_slice: MerkleVerifiedSliceProduct,
    ) -> (Vec<SwarmLocatorProduct>, u64, bool) {
        let mut guard = self
            .torrents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let torrent = guard.entry(*key).or_insert_with(ManagedSwarmTorrent::new);
        torrent.staged_empty_root_leaf = Some(root_leaf_slice);
        for loc in locators {
            if let Some(dedup) = locator_dedup_key(loc)
                && torrent.locator_keys.insert(dedup)
            {
                torrent.registered_locators.push(loc.clone());
            }
        }
        (locators.to_vec(), 0_u64, true)
    }

    pub(super) fn stage_verified_pieces(
        &self,
        key: &SwarmObjectKey,
        locators: &[SwarmLocatorProduct],
        pieces: Vec<VerifiedTransportPiece>,
        total_piece_count: u64,
    ) -> (Vec<SwarmLocatorProduct>, u64, bool) {
        let mut guard = self
            .torrents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let torrent = guard.entry(*key).or_insert_with(ManagedSwarmTorrent::new);
        for piece in pieces {
            torrent.staged_pieces.insert(piece.piece_index(), piece);
        }
        for loc in locators {
            if let Some(dedup) = locator_dedup_key(loc)
                && torrent.locator_keys.insert(dedup)
            {
                torrent.registered_locators.push(loc.clone());
            }
        }
        let staged_count = u64::try_from(torrent.staged_pieces.len()).unwrap_or(u64::MAX);
        (
            locators.to_vec(),
            staged_count,
            staged_count == total_piece_count,
        )
    }

    pub(super) fn record_locally_verified_pieces(
        &self,
        key: &SwarmObjectKey,
        pieces: &[VerifiedTransportPiece],
    ) -> u64 {
        let mut guard = self
            .torrents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let torrent = guard.entry(*key).or_insert_with(ManagedSwarmTorrent::new);
        for piece in pieces {
            torrent.locally_verified_pieces.insert(piece.piece_index());
        }
        u64::try_from(torrent.locally_verified_pieces.len()).unwrap_or(u64::MAX)
    }

    pub(super) fn fetch_empty_root_leaf(
        &self,
        key: &SwarmObjectKey,
        locators: &[SwarmLocatorProduct],
    ) -> EmptyLeafFetchOutcome {
        let guard = self
            .torrents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(torrent) = guard.get(key) else {
            return EmptyLeafFetchOutcome::Missing;
        };
        let active_locator = locators
            .iter()
            .find(|loc| {
                locator_dedup_key(loc).is_some_and(|dedup| torrent.locator_keys.contains(&dedup))
            })
            .cloned();
        match (active_locator, torrent.staged_empty_root_leaf.clone()) {
            (Some(active_locator), Some(root_leaf_slice)) => EmptyLeafFetchOutcome::Found {
                active_locator,
                root_leaf_slice,
            },
            _ => EmptyLeafFetchOutcome::Missing,
        }
    }

    pub(super) fn fetch_requested_pieces(
        &self,
        key: &SwarmObjectKey,
        locators: &[SwarmLocatorProduct],
        piece_indices: &[PieceIndex],
    ) -> PiecesFetchOutcome {
        let guard = self
            .torrents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(torrent) = guard.get(key) else {
            return PiecesFetchOutcome::Incomplete {
                verified_prefix_count: 0_u64,
                next_missing_piece_index: piece_indices[0],
            };
        };
        let Some(active_locator) = locators
            .iter()
            .find(|loc| {
                locator_dedup_key(loc).is_some_and(|dedup| torrent.locator_keys.contains(&dedup))
            })
            .cloned()
        else {
            return PiecesFetchOutcome::Incomplete {
                verified_prefix_count: 0_u64,
                next_missing_piece_index: piece_indices[0],
            };
        };

        let mut collected = Vec::with_capacity(piece_indices.len());
        for &piece_index in piece_indices {
            if let Some(piece) = torrent.staged_pieces.get(&piece_index) {
                collected.push(piece.clone());
            } else {
                return PiecesFetchOutcome::Incomplete {
                    verified_prefix_count: u64::try_from(collected.len()).unwrap_or(u64::MAX),
                    next_missing_piece_index: piece_index,
                };
            }
        }
        PiecesFetchOutcome::Complete {
            active_locator,
            pieces: collected,
        }
    }
}
