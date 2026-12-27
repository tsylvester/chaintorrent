//! Deterministic BitTorrent v1 metainfo/BTIH derivation, locator deduplication keys,
//! and candidate-peer endpoint extraction for [`super::engine`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use librqbit::{Magnet, torrent_from_bytes};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, CandidatePeerEndpoint, CandidatePeerProduct,
    DecodeCandidatePeerParams, DecodeSwarmLocatorParams, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorScope,
    SwarmLocatorTargetView, SwarmLocatorView,
};
use transport_port::declaration::{SwarmObjectIdentity, SwarmObjectTarget, TransportOperationKind};

use crate::error::{
    RqbitEngineDiagnosticSummary, RqbitEngineFaultKind, RqbitEngineFaultParams, RqbitTransportError,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LocatorDedupKey {
    scope: SwarmLocatorScope,
    object_root: MerkleRoot,
    btih: [u8; BTIH_V1_BYTE_LENGTH],
}

fn bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

fn bencode_u64(out: &mut Vec<u8>, value: u64) {
    out.push(b'i');
    out.extend_from_slice(value.to_string().as_bytes());
    out.push(b'e');
}

pub(super) fn metadata_fault() -> RqbitTransportError {
    RqbitTransportError::from_engine_fault(RqbitEngineFaultParams {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        fault: RqbitEngineFaultKind::TorrentMetadataInvalid,
        summary: RqbitEngineDiagnosticSummary::from_static_fault(
            RqbitEngineFaultKind::TorrentMetadataInvalid,
        ),
    })
}

fn encode_hex_btih(btih: &[u8; BTIH_V1_BYTE_LENGTH]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(BTIH_V1_BYTE_LENGTH.saturating_mul(2));
    for &b in btih {
        out.push(char::from(HEX[usize::from(b >> 4_u8)]));
        out.push(char::from(HEX[usize::from(b & 0x0F_u8)]));
    }
    out
}

pub(super) fn locator_dedup_key(locator: &SwarmLocatorProduct) -> Option<LocatorDedupKey> {
    let decoded = locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: locator.form(),
        })
        .ok()?;
    let btih = match decoded.view.addressing {
        SwarmLocatorPayloadView::BitTorrentV1(v1) => v1.btih,
        SwarmLocatorPayloadView::MerkleStreamNative(_) => return None,
    };
    let (scope, object_root) = match decoded.view.target {
        SwarmLocatorTargetView::RootOnly { object_root } => {
            (SwarmLocatorScope::RootOnly, object_root)
        }
        SwarmLocatorTargetView::DeploymentCiphertext { object_root, .. } => {
            (SwarmLocatorScope::DeploymentCiphertext, object_root)
        }
        SwarmLocatorTargetView::DeploymentSidecar { object_root, .. } => {
            (SwarmLocatorScope::DeploymentSidecar, object_root)
        }
    };
    Some(LocatorDedupKey {
        scope,
        object_root,
        btih,
    })
}

pub(super) fn extract_peer_socket_addr(peer: &CandidatePeerProduct) -> Option<SocketAddr> {
    let decoded = peer
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: peer.form(),
        })
        .ok()?;
    match decoded.view.endpoint {
        CandidatePeerEndpoint::Ipv4(v4) => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(v4.octets)),
            v4.port,
        )),
        CandidatePeerEndpoint::Ipv6(v6) => Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(v6.octets)),
            v6.port,
        )),
        CandidatePeerEndpoint::OverlayRelay(_) => None,
    }
}

pub(super) fn derive_bittorrent_v1_locator_for_target(
    target: &SwarmObjectTarget,
    expected_locator_form: SwarmLocatorForm,
) -> Result<SwarmLocatorProduct, RqbitTransportError> {
    let mut canonical_name = Vec::with_capacity(160);
    canonical_name.extend_from_slice(target.form().object_kind.name().as_bytes());
    canonical_name.push(b':');
    canonical_name.extend_from_slice(target.decoded_root().as_bytes());
    match target.identity() {
        SwarmObjectIdentity::RootScopedCiphertext => {}
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            canonical_name.push(b':');
            let view = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deployment_id.form_descriptor(),
                })
                .map_err(|_| metadata_fault())?;
            canonical_name.extend_from_slice(&view.bytes);
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => {
            canonical_name.push(b':');
            let dep_view = deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deployment_id.form_descriptor(),
                })
                .map_err(|_| metadata_fault())?;
            let param_view = parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: parameter_set_digest.form_descriptor(),
                })
                .map_err(|_| metadata_fault())?;
            canonical_name.extend_from_slice(&dep_view.bytes);
            canonical_name.push(b':');
            canonical_name.extend_from_slice(&param_view.bytes);
        }
    }

    let mut torrent_bytes = Vec::with_capacity(canonical_name.len().saturating_add(96));
    torrent_bytes.extend_from_slice(b"d4:infod6:length");
    bencode_u64(&mut torrent_bytes, target.total_byte_length());
    torrent_bytes.extend_from_slice(b"4:name");
    bencode_bytes(&mut torrent_bytes, &canonical_name);
    torrent_bytes.extend_from_slice(b"12:piece length");
    bencode_u64(&mut torrent_bytes, u64::from(target.piece_size_bytes()));
    torrent_bytes.extend_from_slice(b"6:pieces0:ee");

    let parsed = torrent_from_bytes(&torrent_bytes).map_err(|_| metadata_fault())?;
    let btih = parsed.info_hash.0;
    let magnet_uri = format!("magnet:?xt=urn:btih:{}", encode_hex_btih(&btih));
    if Magnet::parse(&magnet_uri).is_err() {
        return Err(metadata_fault());
    }

    let locator_target = match target.identity() {
        SwarmObjectIdentity::RootScopedCiphertext => SwarmLocatorTargetView::RootOnly {
            object_root: target.decoded_root(),
        },
        SwarmObjectIdentity::DeploymentCiphertext { deployment_id } => {
            SwarmLocatorTargetView::DeploymentCiphertext {
                deployment_id: deployment_id.clone(),
                object_root: target.decoded_root(),
            }
        }
        SwarmObjectIdentity::HeaderSidecar {
            deployment_id,
            parameter_set_digest,
        } => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: deployment_id.clone(),
            parameter_set_digest: parameter_set_digest.clone(),
            object_root: target.decoded_root(),
        },
    };

    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: expected_locator_form,
        view: SwarmLocatorView {
            target: locator_target,
            addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                btih,
                magnet_uri,
            }),
        },
    })
    .map_err(|_| metadata_fault())
}
