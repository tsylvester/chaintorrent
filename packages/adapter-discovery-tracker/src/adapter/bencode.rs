//! Bounded BEP-3 HTTP tracker announce request builder, HTTP/1.x response framing parser,
//! and depth-limited bencode peer-list decoder (`SW-02@v3`, `XA-04@v4`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
};

use crate::error::TrackerProtocolRefusalReason;
use crate::settings::TrackerEndpointUrl;

use super::interface::{
    TRACKER_BTIH_V1_BYTE_LENGTH, TRACKER_COMPACT_IPV4_PEER_BYTES, TRACKER_COMPACT_IPV6_PEER_BYTES,
};

const MAX_BENCODE_DEPTH: usize = 16_usize;
const DEFAULT_ANNOUNCE_PEER_ID: &str = "-CT0001-000000000000";
const DEFAULT_ANNOUNCE_PORT: u16 = 6_881_u16;

pub(super) struct HttpResponseError {
    pub(super) reason: TrackerProtocolRefusalReason,
    pub(super) status_code: Option<u16>,
}

fn percent_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for &byte in bytes {
        out.push('%');
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        out.push(char::from(HEX[hi]));
        out.push(char::from(HEX[lo]));
    }
    out
}

pub(super) fn build_http_announce_request(
    url: &TrackerEndpointUrl,
    info_hash: [u8; TRACKER_BTIH_V1_BYTE_LENGTH],
    numwant: usize,
) -> Vec<u8> {
    let encoded_hash = percent_encode_bytes(&info_hash);
    let host_header = if url.host().contains(':') {
        format!("[{}]:{}", url.host(), url.port())
    } else {
        format!("{}:{}", url.host(), url.port())
    };
    let path = if url.path().is_empty() {
        "/announce"
    } else {
        url.path()
    };
    format!(
        "GET {path}?info_hash={encoded_hash}&peer_id={DEFAULT_ANNOUNCE_PEER_ID}&port={DEFAULT_ANNOUNCE_PORT}&uploaded=0&downloaded=0&left=0&compact=1&numwant={numwant} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: ChainTorrent/0.1\r\n\r\n"
    )
    .into_bytes()
}

pub(super) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .and_then(|pos| pos.checked_add(4))
}

pub(super) fn parse_content_length_from_headers(header_bytes: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(header_bytes).ok()?;
    for line in text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            return value.trim().parse::<usize>().ok();
        }
    }
    None
}

fn is_chunked_transfer_encoding(header_bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(header_bytes) else {
        return false;
    };
    for line in text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            return true;
        }
    }
    false
}

fn decode_chunked_body(
    raw_body: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>, HttpResponseError> {
    let mut cursor: usize = 0;
    let mut decoded = Vec::new();
    loop {
        let rest = raw_body.get(cursor..).ok_or(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        })?;
        let Some(crlf_rel) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err(HttpResponseError {
                reason: TrackerProtocolRefusalReason::TruncatedFrame,
                status_code: None,
            });
        };
        let size_line = std::str::from_utf8(&rest[..crlf_rel]).map_err(|_| HttpResponseError {
            reason: TrackerProtocolRefusalReason::MalformedBencode,
            status_code: None,
        })?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| HttpResponseError {
            reason: TrackerProtocolRefusalReason::MalformedBencode,
            status_code: None,
        })?;
        cursor = cursor
            .checked_add(crlf_rel)
            .and_then(|v| v.checked_add(2))
            .ok_or(HttpResponseError {
                reason: TrackerProtocolRefusalReason::TruncatedFrame,
                status_code: None,
            })?;
        if chunk_len == 0 {
            return Ok(decoded);
        }
        let next_total = decoded
            .len()
            .checked_add(chunk_len)
            .ok_or(HttpResponseError {
                reason: TrackerProtocolRefusalReason::OversizedResponse,
                status_code: None,
            })?;
        if next_total > max_body_bytes {
            return Err(HttpResponseError {
                reason: TrackerProtocolRefusalReason::OversizedResponse,
                status_code: None,
            });
        }
        let chunk_end = cursor.checked_add(chunk_len).ok_or(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        })?;
        let chunk = raw_body.get(cursor..chunk_end).ok_or(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        })?;
        decoded.extend_from_slice(chunk);
        let trailer_end = chunk_end.checked_add(2).ok_or(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        })?;
        let trailer = raw_body
            .get(chunk_end..trailer_end)
            .ok_or(HttpResponseError {
                reason: TrackerProtocolRefusalReason::TruncatedFrame,
                status_code: None,
            })?;
        if trailer != b"\r\n" {
            return Err(HttpResponseError {
                reason: TrackerProtocolRefusalReason::TruncatedFrame,
                status_code: None,
            });
        }
        cursor = trailer_end;
    }
}

pub(super) fn parse_http_tracker_response(
    raw_response: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<CandidatePeerEndpoint>, HttpResponseError> {
    let Some(header_end) = find_header_end(raw_response) else {
        return Err(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        });
    };
    let header_bytes = &raw_response[..header_end];
    let first_line_end =
        header_bytes
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(HttpResponseError {
                reason: TrackerProtocolRefusalReason::TruncatedFrame,
                status_code: None,
            })?;
    let status_line =
        std::str::from_utf8(&header_bytes[..first_line_end]).map_err(|_| HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        });
    }
    let status_code = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        })?;
    if status_code != 200 {
        return Err(HttpResponseError {
            reason: TrackerProtocolRefusalReason::HttpStatusRejected,
            status_code: Some(status_code),
        });
    }

    let raw_body = &raw_response[header_end..];
    let body_owned: Vec<u8>;
    let body_slice: &[u8] = if is_chunked_transfer_encoding(header_bytes) {
        body_owned = decode_chunked_body(raw_body, max_body_bytes)?;
        &body_owned
    } else {
        if let Some(expected_len) = parse_content_length_from_headers(header_bytes) {
            if expected_len > max_body_bytes {
                return Err(HttpResponseError {
                    reason: TrackerProtocolRefusalReason::OversizedResponse,
                    status_code: None,
                });
            }
            if raw_body.len() < expected_len {
                return Err(HttpResponseError {
                    reason: TrackerProtocolRefusalReason::TruncatedFrame,
                    status_code: None,
                });
            }
            &raw_body[..expected_len]
        } else {
            if raw_body.len() > max_body_bytes {
                return Err(HttpResponseError {
                    reason: TrackerProtocolRefusalReason::OversizedResponse,
                    status_code: None,
                });
            }
            raw_body
        }
    };

    if body_slice.is_empty() {
        return Err(HttpResponseError {
            reason: TrackerProtocolRefusalReason::TruncatedFrame,
            status_code: None,
        });
    }

    parse_bencoded_announce_body(body_slice).map_err(|reason| HttpResponseError {
        reason,
        status_code: None,
    })
}

enum BencodeValue<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BencodeValue<'a>>),
    Dict(BTreeMap<&'a [u8], BencodeValue<'a>>),
}

fn parse_bencode_value<'a>(
    input: &'a [u8],
    cursor: &mut usize,
    depth: usize,
) -> Result<BencodeValue<'a>, TrackerProtocolRefusalReason> {
    if depth > MAX_BENCODE_DEPTH {
        return Err(TrackerProtocolRefusalReason::MalformedBencode);
    }
    let &tag = input
        .get(*cursor)
        .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
    match tag {
        b'i' => {
            *cursor = cursor
                .checked_add(1)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let start = *cursor;
            let rel_end = input
                .get(start..)
                .and_then(|slice| slice.iter().position(|&b| b == b'e'))
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let num_bytes = &input[start
                ..start
                    .checked_add(rel_end)
                    .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?];
            let num_str = std::str::from_utf8(num_bytes)
                .map_err(|_| TrackerProtocolRefusalReason::MalformedBencode)?;
            let parsed = num_str
                .parse::<i64>()
                .map_err(|_| TrackerProtocolRefusalReason::MalformedBencode)?;
            *cursor = start
                .checked_add(rel_end)
                .and_then(|v| v.checked_add(1))
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            Ok(BencodeValue::Int(parsed))
        }
        b'l' => {
            *cursor = cursor
                .checked_add(1)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let next_depth = depth
                .checked_add(1)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let mut items = Vec::new();
            loop {
                let &next_byte = input
                    .get(*cursor)
                    .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
                if next_byte == b'e' {
                    *cursor = cursor
                        .checked_add(1)
                        .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
                    break;
                }
                items.push(parse_bencode_value(input, cursor, next_depth)?);
            }
            Ok(BencodeValue::List(items))
        }
        b'd' => {
            *cursor = cursor
                .checked_add(1)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let next_depth = depth
                .checked_add(1)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let mut map = BTreeMap::new();
            loop {
                let &next_byte = input
                    .get(*cursor)
                    .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
                if next_byte == b'e' {
                    *cursor = cursor
                        .checked_add(1)
                        .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
                    break;
                }
                let key = match parse_bencode_value(input, cursor, next_depth)? {
                    BencodeValue::Bytes(bytes) => bytes,
                    BencodeValue::Int(_) | BencodeValue::List(_) | BencodeValue::Dict(_) => {
                        return Err(TrackerProtocolRefusalReason::MalformedBencode);
                    }
                };
                let value = parse_bencode_value(input, cursor, next_depth)?;
                map.insert(key, value);
            }
            Ok(BencodeValue::Dict(map))
        }
        b'0'..=b'9' => {
            let start = *cursor;
            let rel_colon = input
                .get(start..)
                .and_then(|slice| slice.iter().position(|&b| b == b':'))
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let len_end = start
                .checked_add(rel_colon)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let len_str = std::str::from_utf8(&input[start..len_end])
                .map_err(|_| TrackerProtocolRefusalReason::MalformedBencode)?;
            let byte_len = len_str
                .parse::<usize>()
                .map_err(|_| TrackerProtocolRefusalReason::MalformedBencode)?;
            let data_start = len_end
                .checked_add(1)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let data_end = data_start
                .checked_add(byte_len)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            let bytes = input
                .get(data_start..data_end)
                .ok_or(TrackerProtocolRefusalReason::MalformedBencode)?;
            *cursor = data_end;
            Ok(BencodeValue::Bytes(bytes))
        }
        _ => Err(TrackerProtocolRefusalReason::MalformedBencode),
    }
}

pub(super) fn decode_compact_ipv4_peers(
    bytes: &[u8],
) -> Result<Vec<CandidatePeerEndpoint>, TrackerProtocolRefusalReason> {
    let (chunks, remainder) = bytes.as_chunks::<TRACKER_COMPACT_IPV4_PEER_BYTES>();
    if !remainder.is_empty() {
        return Err(TrackerProtocolRefusalReason::MalformedPeerList);
    }
    let mut peers = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let octets = [chunk[0], chunk[1], chunk[2], chunk[3]];
        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
        peers.push(CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets,
            port,
        }));
    }
    Ok(peers)
}

pub(super) fn decode_compact_ipv6_peers(
    bytes: &[u8],
) -> Result<Vec<CandidatePeerEndpoint>, TrackerProtocolRefusalReason> {
    let (chunks, remainder) = bytes.as_chunks::<TRACKER_COMPACT_IPV6_PEER_BYTES>();
    if !remainder.is_empty() {
        return Err(TrackerProtocolRefusalReason::MalformedPeerList);
    }
    let mut peers = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let mut octets = [0_u8; 16];
        octets.copy_from_slice(&chunk[..16]);
        let port = u16::from_be_bytes([chunk[16], chunk[17]]);
        peers.push(CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
            octets,
            port,
        }));
    }
    Ok(peers)
}

fn decode_dict_peer_list(
    items: &[BencodeValue<'_>],
) -> Result<Vec<CandidatePeerEndpoint>, TrackerProtocolRefusalReason> {
    let mut peers = Vec::with_capacity(items.len());
    for item in items {
        let BencodeValue::Dict(entry) = item else {
            return Err(TrackerProtocolRefusalReason::MalformedPeerList);
        };
        let Some(BencodeValue::Bytes(ip_bytes)) = entry.get(b"ip".as_slice()) else {
            return Err(TrackerProtocolRefusalReason::MalformedPeerList);
        };
        let ip_str = std::str::from_utf8(ip_bytes)
            .map_err(|_| TrackerProtocolRefusalReason::MalformedPeerList)?;
        let ip_addr = ip_str
            .parse::<IpAddr>()
            .map_err(|_| TrackerProtocolRefusalReason::MalformedPeerList)?;
        let Some(BencodeValue::Int(port_i64)) = entry.get(b"port".as_slice()) else {
            return Err(TrackerProtocolRefusalReason::MalformedPeerList);
        };
        let port = u16::try_from(*port_i64)
            .map_err(|_| TrackerProtocolRefusalReason::MalformedPeerList)?;
        match ip_addr {
            IpAddr::V4(v4) => peers.push(CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: v4.octets(),
                port,
            })),
            IpAddr::V6(v6) => peers.push(CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets: v6.octets(),
                port,
            })),
        }
    }
    Ok(peers)
}

fn parse_bencoded_announce_body(
    body: &[u8],
) -> Result<Vec<CandidatePeerEndpoint>, TrackerProtocolRefusalReason> {
    let mut cursor: usize = 0;
    let root = parse_bencode_value(body, &mut cursor, 0)?;
    if cursor != body.len() {
        return Err(TrackerProtocolRefusalReason::MalformedBencode);
    }
    let BencodeValue::Dict(dict) = root else {
        return Err(TrackerProtocolRefusalReason::MalformedBencode);
    };
    if dict.contains_key(b"failure reason".as_slice()) {
        return Err(TrackerProtocolRefusalReason::TrackerFailureReason);
    }
    let mut peers = Vec::new();
    if let Some(peers_val) = dict.get(b"peers".as_slice()) {
        match peers_val {
            BencodeValue::Bytes(compact) => {
                peers.extend(decode_compact_ipv4_peers(compact)?);
            }
            BencodeValue::List(items) => {
                peers.extend(decode_dict_peer_list(items)?);
            }
            BencodeValue::Int(_) | BencodeValue::Dict(_) => {
                return Err(TrackerProtocolRefusalReason::MalformedPeerList);
            }
        }
    }
    if let Some(peers6_val) = dict.get(b"peers6".as_slice()) {
        match peers6_val {
            BencodeValue::Bytes(compact6) => {
                peers.extend(decode_compact_ipv6_peers(compact6)?);
            }
            BencodeValue::Int(_) | BencodeValue::List(_) | BencodeValue::Dict(_) => {
                return Err(TrackerProtocolRefusalReason::MalformedPeerList);
            }
        }
    }
    Ok(peers)
}
