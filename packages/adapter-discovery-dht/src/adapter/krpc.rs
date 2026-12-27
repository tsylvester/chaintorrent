//! Bounded mainline DHT BEP 5 / BEP 32 KRPC `get_peers` bencode query encoding and
//! untrusted response decoding (`SW-02@v3`, `XA-04@v4`).

use std::collections::BTreeMap;

use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, IPV6_OCTET_LENGTH, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
};

use crate::error::DhtKrpcRefusalReason;

use super::interface::{
    DHT_KRPC_COMPACT_IPV4_PEER_BYTES, DHT_KRPC_COMPACT_IPV6_PEER_BYTES, DHT_KRPC_INFO_HASH_BYTES,
    DHT_KRPC_TRANSACTION_ID_BYTES,
};

const LOCAL_DHT_QUERY_NODE_ID: &[u8; 20] = b"chaintorrent-dht-v01";
const MAX_BENCODE_NESTING_DEPTH: usize = 16_usize;

/// Parsed outcome of a validated KRPC UDP response datagram.
pub(super) enum KrpcResponseOutcome {
    /// Valid BEP 5 / BEP 32 `get_peers` reply containing `0..` compact IPv4/IPv6 peer endpoints.
    Peers(Vec<CandidatePeerEndpoint>),
    /// Valid BEP 5 KRPC error reply (`"y": "e"`) from a remote bootstrap node.
    RemoteError,
}

/// Encodes a canonical BEP 5 KRPC `get_peers` query datagram for `info_hash` and `tx_id`.
pub(super) fn encode_get_peers_query(
    tx_id: [u8; DHT_KRPC_TRANSACTION_ID_BYTES],
    info_hash: [u8; DHT_KRPC_INFO_HASH_BYTES],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(108);
    out.extend_from_slice(b"d1:ad2:id20:");
    out.extend_from_slice(LOCAL_DHT_QUERY_NODE_ID);
    out.extend_from_slice(b"9:info_hash20:");
    out.extend_from_slice(&info_hash);
    out.extend_from_slice(b"e1:q9:get_peers1:t2:");
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(b"1:y1:qe");
    out
}

#[derive(Debug)]
enum BencodeValue<'a> {
    Int,
    Bytes(&'a [u8]),
    List(Vec<BencodeValue<'a>>),
    Dict(BTreeMap<&'a [u8], BencodeValue<'a>>),
}

fn parse_bencode_value<'a>(
    input: &'a [u8],
    cursor: &mut usize,
    depth: usize,
) -> Result<BencodeValue<'a>, DhtKrpcRefusalReason> {
    if depth > MAX_BENCODE_NESTING_DEPTH {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    }
    let Some(&tag) = input.get(*cursor) else {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    };
    match tag {
        b'i' => {
            *cursor = cursor
                .checked_add(1)
                .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
            let start = *cursor;
            while let Some(&byte) = input.get(*cursor) {
                if byte == b'e' {
                    if *cursor == start {
                        return Err(DhtKrpcRefusalReason::MalformedBencode);
                    }
                    let digits = &input[start..*cursor];
                    validate_bencode_int_digits(digits)?;
                    *cursor = cursor
                        .checked_add(1)
                        .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
                    return Ok(BencodeValue::Int);
                }
                *cursor = cursor
                    .checked_add(1)
                    .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
            }
            Err(DhtKrpcRefusalReason::MalformedBencode)
        }
        b'l' => {
            *cursor = cursor
                .checked_add(1)
                .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
            let mut items = Vec::new();
            loop {
                let Some(&next) = input.get(*cursor) else {
                    return Err(DhtKrpcRefusalReason::MalformedBencode);
                };
                if next == b'e' {
                    *cursor = cursor
                        .checked_add(1)
                        .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
                    return Ok(BencodeValue::List(items));
                }
                let next_depth = depth
                    .checked_add(1)
                    .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
                items.push(parse_bencode_value(input, cursor, next_depth)?);
            }
        }
        b'd' => {
            *cursor = cursor
                .checked_add(1)
                .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
            let mut entries = BTreeMap::new();
            loop {
                let Some(&next) = input.get(*cursor) else {
                    return Err(DhtKrpcRefusalReason::MalformedBencode);
                };
                if next == b'e' {
                    *cursor = cursor
                        .checked_add(1)
                        .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
                    return Ok(BencodeValue::Dict(entries));
                }
                let key = parse_bencode_bytes(input, cursor)?;
                let next_depth = depth
                    .checked_add(1)
                    .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
                let value = parse_bencode_value(input, cursor, next_depth)?;
                entries.insert(key, value);
            }
        }
        b'0'..=b'9' => Ok(BencodeValue::Bytes(parse_bencode_bytes(input, cursor)?)),
        _ => Err(DhtKrpcRefusalReason::MalformedBencode),
    }
}

fn validate_bencode_int_digits(digits: &[u8]) -> Result<(), DhtKrpcRefusalReason> {
    if digits.is_empty() {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    }
    let body = if digits[0] == b'-' {
        let rest = &digits[1..];
        if rest.is_empty() || rest == b"0" {
            return Err(DhtKrpcRefusalReason::MalformedBencode);
        }
        rest
    } else {
        digits
    };
    if body.len() > 1 && body[0] == b'0' {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    }
    if !body.iter().all(u8::is_ascii_digit) {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    }
    Ok(())
}

fn parse_bencode_bytes<'a>(
    input: &'a [u8],
    cursor: &mut usize,
) -> Result<&'a [u8], DhtKrpcRefusalReason> {
    let start = *cursor;
    let mut len: usize = 0;
    let mut saw_digit = false;
    while let Some(&byte) = input.get(*cursor) {
        if byte == b':' {
            if !saw_digit {
                return Err(DhtKrpcRefusalReason::MalformedBencode);
            }
            if cursor.saturating_sub(start) > 1 && input[start] == b'0' {
                return Err(DhtKrpcRefusalReason::MalformedBencode);
            }
            *cursor = cursor
                .checked_add(1)
                .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
            let end = cursor
                .checked_add(len)
                .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
            let slice = input
                .get(*cursor..end)
                .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
            *cursor = end;
            return Ok(slice);
        }
        if !byte.is_ascii_digit() {
            return Err(DhtKrpcRefusalReason::MalformedBencode);
        }
        saw_digit = true;
        let digit = usize::from(byte.saturating_sub(b'0'));
        len = len
            .checked_mul(10)
            .and_then(|acc| acc.checked_add(digit))
            .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
        *cursor = cursor
            .checked_add(1)
            .ok_or(DhtKrpcRefusalReason::MalformedBencode)?;
    }
    Err(DhtKrpcRefusalReason::MalformedBencode)
}

fn decode_compact_ipv4_list(
    value: &BencodeValue<'_>,
    out: &mut Vec<CandidatePeerEndpoint>,
) -> Result<(), DhtKrpcRefusalReason> {
    let BencodeValue::List(items) = value else {
        return Err(DhtKrpcRefusalReason::InvalidCompactPeerPayload);
    };
    for item in items {
        let BencodeValue::Bytes(raw) = item else {
            return Err(DhtKrpcRefusalReason::InvalidCompactPeerPayload);
        };
        if raw.len() != DHT_KRPC_COMPACT_IPV4_PEER_BYTES {
            return Err(DhtKrpcRefusalReason::InvalidCompactPeerPayload);
        }
        let octets = [raw[0], raw[1], raw[2], raw[3]];
        let port = u16::from_be_bytes([raw[4], raw[5]]);
        out.push(CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets,
            port,
        }));
    }
    Ok(())
}

fn decode_compact_ipv6_list(
    value: &BencodeValue<'_>,
    out: &mut Vec<CandidatePeerEndpoint>,
) -> Result<(), DhtKrpcRefusalReason> {
    let BencodeValue::List(items) = value else {
        return Err(DhtKrpcRefusalReason::InvalidCompactPeerPayload);
    };
    for item in items {
        let BencodeValue::Bytes(raw) = item else {
            return Err(DhtKrpcRefusalReason::InvalidCompactPeerPayload);
        };
        if raw.len() != DHT_KRPC_COMPACT_IPV6_PEER_BYTES {
            return Err(DhtKrpcRefusalReason::InvalidCompactPeerPayload);
        }
        let mut octets = [0_u8; IPV6_OCTET_LENGTH];
        octets.copy_from_slice(&raw[..IPV6_OCTET_LENGTH]);
        let port = u16::from_be_bytes([raw[16], raw[17]]);
        out.push(CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
            octets,
            port,
        }));
    }
    Ok(())
}

/// Decodes and validates an untrusted mainline DHT KRPC response datagram against
/// `max_udp_datagram_bytes` and active query `expected_tx_ids`.
pub(super) fn decode_krpc_response(
    datagram: &[u8],
    max_udp_datagram_bytes: usize,
    expected_tx_ids: &[[u8; DHT_KRPC_TRANSACTION_ID_BYTES]],
) -> Result<KrpcResponseOutcome, DhtKrpcRefusalReason> {
    if datagram.len() > max_udp_datagram_bytes {
        return Err(DhtKrpcRefusalReason::OversizedDatagram);
    }

    let mut cursor = 0_usize;
    let parsed = parse_bencode_value(datagram, &mut cursor, 0)?;
    if cursor != datagram.len() {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    }

    let BencodeValue::Dict(root) = parsed else {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    };

    let Some(BencodeValue::Bytes(tx_bytes)) = root.get(b"t".as_slice()) else {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    };
    if tx_bytes.len() != DHT_KRPC_TRANSACTION_ID_BYTES {
        return Err(DhtKrpcRefusalReason::UnexpectedTransactionId);
    }
    let received_tx = [tx_bytes[0], tx_bytes[1]];
    if !expected_tx_ids.contains(&received_tx) {
        return Err(DhtKrpcRefusalReason::UnexpectedTransactionId);
    }

    let Some(BencodeValue::Bytes(msg_type)) = root.get(b"y".as_slice()) else {
        return Err(DhtKrpcRefusalReason::MalformedBencode);
    };
    match *msg_type {
        b"e" => Ok(KrpcResponseOutcome::RemoteError),
        b"r" => {
            let Some(BencodeValue::Dict(reply_dict)) = root.get(b"r".as_slice()) else {
                return Err(DhtKrpcRefusalReason::MalformedBencode);
            };
            let mut endpoints = Vec::new();
            if let Some(values) = reply_dict.get(b"values".as_slice()) {
                decode_compact_ipv4_list(values, &mut endpoints)?;
            }
            if let Some(values6) = reply_dict.get(b"values6".as_slice()) {
                decode_compact_ipv6_list(values6, &mut endpoints)?;
            }
            Ok(KrpcResponseOutcome::Peers(endpoints))
        }
        _ => Err(DhtKrpcRefusalReason::MalformedBencode),
    }
}
