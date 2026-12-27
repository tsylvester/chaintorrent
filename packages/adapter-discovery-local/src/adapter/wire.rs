//! Bounded `CTLD` v1 local LAN discovery UDP query and peer-announcement datagram framing
//! (`<= MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES`, zero `unsafe`, zero panicking indexing).

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
};

use super::interface::{
    LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC, LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION,
    MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES,
};

const MSG_KIND_QUERY: u8 = 1_u8;
const MSG_KIND_RESPONSE: u8 = 2_u8;

const ENDPOINT_KIND_IPV4: u8 = 1_u8;
const ENDPOINT_KIND_IPV6: u8 = 2_u8;

const HEADER_BYTES: usize = 6_usize;
const QUERY_DATAGRAM_BYTES: usize = 71_usize;
const RESPONSE_HEADER_BYTES: usize = 72_usize;

#[cfg(test)]
const IPV4_RECORD_BYTES: usize = 7_usize;
#[cfg(test)]
const IPV6_RECORD_BYTES: usize = 19_usize;

pub(super) struct DecodedPeerResponse {
    pub(super) object_root: MerkleRoot,
    pub(super) endpoints: Vec<CandidatePeerEndpoint>,
}

pub(super) fn encode_query_datagram(object_root: &MerkleRoot) -> [u8; QUERY_DATAGRAM_BYTES] {
    let mut out = [0_u8; QUERY_DATAGRAM_BYTES];
    out[0..4].copy_from_slice(&LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC);
    out[4] = LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION;
    out[5] = MSG_KIND_QUERY;
    out[6] = object_root.scheme_id().wire_code();
    out[7..QUERY_DATAGRAM_BYTES].copy_from_slice(object_root.as_bytes());
    out
}

#[cfg(test)]
pub(super) fn decode_query_datagram(bytes: &[u8]) -> Result<MerkleRoot, usize> {
    if bytes.len() != QUERY_DATAGRAM_BYTES {
        return Err(bytes.len());
    }
    if bytes[0..4] != LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC
        || bytes[4] != LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION
        || bytes[5] != MSG_KIND_QUERY
    {
        return Err(bytes.len());
    }
    let scheme_id = CommitmentSchemeId::try_from_wire_code(bytes[6]).map_err(|_| bytes.len())?;
    let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    root_bytes.copy_from_slice(&bytes[7..QUERY_DATAGRAM_BYTES]);
    MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: root_bytes,
    })
    .map_err(|_| bytes.len())
}

#[cfg(test)]
pub(super) fn encode_peer_response_datagram(
    object_root: &MerkleRoot,
    endpoints: &[CandidatePeerEndpoint],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(RESPONSE_HEADER_BYTES);
    out.extend_from_slice(&LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC);
    out.push(LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION);
    out.push(MSG_KIND_RESPONSE);
    out.push(object_root.scheme_id().wire_code());
    out.extend_from_slice(object_root.as_bytes());

    let mut encodable: Vec<&CandidatePeerEndpoint> = Vec::new();
    let mut running_len = RESPONSE_HEADER_BYTES;
    for endpoint in endpoints {
        let record_len = match endpoint {
            CandidatePeerEndpoint::Ipv4(_) => IPV4_RECORD_BYTES,
            CandidatePeerEndpoint::Ipv6(_) => IPV6_RECORD_BYTES,
            CandidatePeerEndpoint::OverlayRelay(_) => continue,
        };
        if encodable.len() >= usize::from(u8::MAX) {
            break;
        }
        if running_len.saturating_add(record_len) > MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES {
            break;
        }
        running_len = running_len.saturating_add(record_len);
        encodable.push(endpoint);
    }

    let count_u8 = u8::try_from(encodable.len()).unwrap_or(u8::MAX);
    out.push(count_u8);
    for endpoint in encodable {
        match endpoint {
            CandidatePeerEndpoint::Ipv4(v4) => {
                out.push(ENDPOINT_KIND_IPV4);
                out.extend_from_slice(&v4.octets);
                out.extend_from_slice(&v4.port.to_be_bytes());
            }
            CandidatePeerEndpoint::Ipv6(v6) => {
                out.push(ENDPOINT_KIND_IPV6);
                out.extend_from_slice(&v6.octets);
                out.extend_from_slice(&v6.port.to_be_bytes());
            }
            CandidatePeerEndpoint::OverlayRelay(_) => {}
        }
    }
    out
}

pub(super) fn decode_peer_response_datagram(bytes: &[u8]) -> Result<DecodedPeerResponse, usize> {
    let total_len = bytes.len();
    if !(RESPONSE_HEADER_BYTES..=MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES).contains(&total_len) {
        return Err(total_len);
    }
    let header = bytes.get(0..HEADER_BYTES).ok_or(total_len)?;
    if header.get(0..4) != Some(&LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC[..])
        || header.get(4).copied() != Some(LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION)
        || header.get(5).copied() != Some(MSG_KIND_RESPONSE)
    {
        return Err(total_len);
    }
    let scheme_code = bytes.get(6).copied().ok_or(total_len)?;
    let scheme_id = CommitmentSchemeId::try_from_wire_code(scheme_code).map_err(|_| total_len)?;
    let root_slice = bytes.get(7..QUERY_DATAGRAM_BYTES).ok_or(total_len)?;
    let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    root_bytes.copy_from_slice(root_slice);
    let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id,
        bytes: root_bytes,
    })
    .map_err(|_| total_len)?;

    let peer_count = usize::from(bytes.get(QUERY_DATAGRAM_BYTES).copied().ok_or(total_len)?);
    let mut cursor = RESPONSE_HEADER_BYTES;
    let mut endpoints = Vec::with_capacity(peer_count);

    for _ in 0..peer_count {
        let kind = bytes.get(cursor).copied().ok_or(total_len)?;
        cursor = cursor.checked_add(1).ok_or(total_len)?;
        match kind {
            ENDPOINT_KIND_IPV4 => {
                let octets_end = cursor.checked_add(IPV4_OCTET_LENGTH).ok_or(total_len)?;
                let port_end = octets_end.checked_add(2).ok_or(total_len)?;
                let octets_slice = bytes.get(cursor..octets_end).ok_or(total_len)?;
                let port_slice = bytes.get(octets_end..port_end).ok_or(total_len)?;
                let mut octets = [0_u8; IPV4_OCTET_LENGTH];
                octets.copy_from_slice(octets_slice);
                let mut port_bytes = [0_u8; 2];
                port_bytes.copy_from_slice(port_slice);
                endpoints.push(CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                    octets,
                    port: u16::from_be_bytes(port_bytes),
                }));
                cursor = port_end;
            }
            ENDPOINT_KIND_IPV6 => {
                let octets_end = cursor.checked_add(IPV6_OCTET_LENGTH).ok_or(total_len)?;
                let port_end = octets_end.checked_add(2).ok_or(total_len)?;
                let octets_slice = bytes.get(cursor..octets_end).ok_or(total_len)?;
                let port_slice = bytes.get(octets_end..port_end).ok_or(total_len)?;
                let mut octets = [0_u8; IPV6_OCTET_LENGTH];
                octets.copy_from_slice(octets_slice);
                let mut port_bytes = [0_u8; 2];
                port_bytes.copy_from_slice(port_slice);
                endpoints.push(CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                    octets,
                    port: u16::from_be_bytes(port_bytes),
                }));
                cursor = port_end;
            }
            _ => return Err(total_len),
        }
    }

    if cursor != total_len {
        return Err(total_len);
    }

    Ok(DecodedPeerResponse {
        object_root,
        endpoints,
    })
}
