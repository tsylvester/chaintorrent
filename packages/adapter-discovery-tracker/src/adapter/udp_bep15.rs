//! Bounded BEP-15 binary UDP tracker connect and announce datagram builders and
//! response parsers (`SW-02@v3`, `XA-04@v4`).

use protocol_products::swarm_locators::CandidatePeerEndpoint;

use crate::error::TrackerProtocolRefusalReason;

use super::bencode::{decode_compact_ipv4_peers, decode_compact_ipv6_peers};
use super::interface::{
    TRACKER_BEP15_ACTION_ANNOUNCE, TRACKER_BEP15_ACTION_CONNECT, TRACKER_BEP15_ACTION_ERROR,
    TRACKER_BEP15_PROTOCOL_ID, TRACKER_BTIH_V1_BYTE_LENGTH,
};

const BEP15_CONNECT_REQUEST_BYTES: usize = 16_usize;
const BEP15_CONNECT_RESPONSE_BYTES: usize = 16_usize;
const BEP15_ANNOUNCE_REQUEST_BYTES: usize = 98_usize;
const BEP15_ANNOUNCE_RESPONSE_HEADER_BYTES: usize = 20_usize;
const BEP15_ERROR_HEADER_BYTES: usize = 8_usize;
const BEP15_PEER_ID: [u8; 20] = *b"-CT0001-000000000000";
const BEP15_DEFAULT_PORT: u16 = 6_881_u16;

pub(super) fn derive_bep15_tx_id(
    info_hash: [u8; TRACKER_BTIH_V1_BYTE_LENGTH],
    attempt_index: u8,
    endpoint_index: usize,
    phase_salt: u8,
) -> u32 {
    let base = u32::from_be_bytes([info_hash[0], info_hash[1], info_hash[2], info_hash[3]]);
    let ep_byte = u8::try_from(endpoint_index).unwrap_or(u8::MAX);
    let mix = u32::from_be_bytes([attempt_index, ep_byte, phase_salt, 0xA5]);
    base ^ mix
}

pub(super) fn build_bep15_connect_request(tx_id: u32) -> [u8; BEP15_CONNECT_REQUEST_BYTES] {
    let mut packet = [0_u8; BEP15_CONNECT_REQUEST_BYTES];
    packet[0..8].copy_from_slice(&TRACKER_BEP15_PROTOCOL_ID.to_be_bytes());
    packet[8..12].copy_from_slice(&TRACKER_BEP15_ACTION_CONNECT.to_be_bytes());
    packet[12..16].copy_from_slice(&tx_id.to_be_bytes());
    packet
}

pub(super) fn parse_bep15_connect_response(
    datagram: &[u8],
    expected_tx_id: u32,
) -> Result<u64, TrackerProtocolRefusalReason> {
    if datagram.len() < BEP15_ERROR_HEADER_BYTES {
        return Err(TrackerProtocolRefusalReason::TruncatedFrame);
    }
    let action = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
    let tx_id = u32::from_be_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
    if action == TRACKER_BEP15_ACTION_ERROR {
        if tx_id != expected_tx_id {
            return Err(TrackerProtocolRefusalReason::TransactionIdMismatch);
        }
        return Err(TrackerProtocolRefusalReason::TrackerFailureReason);
    }
    if datagram.len() < BEP15_CONNECT_RESPONSE_BYTES {
        return Err(TrackerProtocolRefusalReason::TruncatedFrame);
    }
    if action != TRACKER_BEP15_ACTION_CONNECT {
        return Err(TrackerProtocolRefusalReason::UnexpectedAction);
    }
    if tx_id != expected_tx_id {
        return Err(TrackerProtocolRefusalReason::TransactionIdMismatch);
    }
    let connection_id = u64::from_be_bytes([
        datagram[8],
        datagram[9],
        datagram[10],
        datagram[11],
        datagram[12],
        datagram[13],
        datagram[14],
        datagram[15],
    ]);
    Ok(connection_id)
}

pub(super) fn build_bep15_announce_request(
    connection_id: u64,
    tx_id: u32,
    info_hash: [u8; TRACKER_BTIH_V1_BYTE_LENGTH],
    numwant: usize,
) -> [u8; BEP15_ANNOUNCE_REQUEST_BYTES] {
    let mut packet = [0_u8; BEP15_ANNOUNCE_REQUEST_BYTES];
    packet[0..8].copy_from_slice(&connection_id.to_be_bytes());
    packet[8..12].copy_from_slice(&TRACKER_BEP15_ACTION_ANNOUNCE.to_be_bytes());
    packet[12..16].copy_from_slice(&tx_id.to_be_bytes());
    packet[16..36].copy_from_slice(&info_hash);
    packet[36..56].copy_from_slice(&BEP15_PEER_ID);
    // downloaded (56..64), left (64..72), uploaded (72..80), event (80..84), ip (84..88) = 0
    packet[88..92].copy_from_slice(&tx_id.to_be_bytes()); // key
    let numwant_i32 = i32::try_from(numwant).unwrap_or(i32::MAX);
    packet[92..96].copy_from_slice(&numwant_i32.to_be_bytes());
    packet[96..98].copy_from_slice(&BEP15_DEFAULT_PORT.to_be_bytes());
    packet
}

pub(super) fn parse_bep15_announce_response(
    datagram: &[u8],
    expected_tx_id: u32,
    is_ipv6_socket: bool,
) -> Result<Vec<CandidatePeerEndpoint>, TrackerProtocolRefusalReason> {
    if datagram.len() < BEP15_ERROR_HEADER_BYTES {
        return Err(TrackerProtocolRefusalReason::TruncatedFrame);
    }
    let action = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
    let tx_id = u32::from_be_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
    if action == TRACKER_BEP15_ACTION_ERROR {
        if tx_id != expected_tx_id {
            return Err(TrackerProtocolRefusalReason::TransactionIdMismatch);
        }
        return Err(TrackerProtocolRefusalReason::TrackerFailureReason);
    }
    if datagram.len() < BEP15_ANNOUNCE_RESPONSE_HEADER_BYTES {
        return Err(TrackerProtocolRefusalReason::TruncatedFrame);
    }
    if action != TRACKER_BEP15_ACTION_ANNOUNCE {
        return Err(TrackerProtocolRefusalReason::UnexpectedAction);
    }
    if tx_id != expected_tx_id {
        return Err(TrackerProtocolRefusalReason::TransactionIdMismatch);
    }
    let peer_bytes = &datagram[BEP15_ANNOUNCE_RESPONSE_HEADER_BYTES..];
    if is_ipv6_socket {
        decode_compact_ipv6_peers(peer_bytes)
    } else {
        decode_compact_ipv4_peers(peer_bytes)
    }
}
