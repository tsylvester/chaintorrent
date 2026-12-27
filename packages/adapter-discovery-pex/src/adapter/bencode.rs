//! Pure iterative bounded-depth BEP-11 `ut_pex` frame decoder (`decode_ut_pex_message_impl`).

use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
};

use crate::error::{PexDiscoveryError, PexProtocolFramingErrorParams, PexProtocolRefusalReason};

use super::interface::{
    BEP10_EXTENDED_MESSAGE_ID, BEP10_EXTENSION_HEADER_BYTES, BEP10_HANDSHAKE_EXTENSION_ID,
    COMPACT_IPV4_PEER_BYTES, COMPACT_IPV6_PEER_BYTES, DecodeUtPexMessageParams,
    DecodeUtPexMessagePayload, DecodeUtPexMessageReturn, MAX_BENCODE_NESTING_DEPTH,
};

#[derive(Clone, Copy)]
enum BencodeContainer {
    List,
    DictExpectKey,
    DictExpectValue {
        is_root_added: bool,
        is_root_added6: bool,
    },
}

fn framing_error(
    reason: PexProtocolRefusalReason,
    observed_byte_length: usize,
) -> PexDiscoveryError {
    PexDiscoveryError::protocol_framing(PexProtocolFramingErrorParams {
        reason,
        observed_byte_length: Some(observed_byte_length),
    })
}

fn parse_bencode_bytes<'a>(input: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let start = *cursor;
    let first = *input.get(start)?;
    if !first.is_ascii_digit() {
        return None;
    }
    let mut len: usize = 0;
    let mut idx = start;
    while let Some(&byte) = input.get(idx) {
        if byte == b':' {
            break;
        }
        if !byte.is_ascii_digit() {
            return None;
        }
        if idx > start && first == b'0' {
            return None;
        }
        let digit = usize::from(byte.checked_sub(b'0')?);
        len = len.checked_mul(10)?.checked_add(digit)?;
        idx = idx.checked_add(1)?;
    }
    if input.get(idx) != Some(&b':') {
        return None;
    }
    let content_start = idx.checked_add(1)?;
    let content_end = content_start.checked_add(len)?;
    let slice = input.get(content_start..content_end)?;
    *cursor = content_end;
    Some(slice)
}

fn skip_bencode_integer(input: &[u8], cursor: &mut usize) -> Option<()> {
    if input.get(*cursor) != Some(&b'i') {
        return None;
    }
    let mut idx = cursor.checked_add(1)?;
    let first = *input.get(idx)?;
    let negative = first == b'-';
    if negative {
        idx = idx.checked_add(1)?;
    }
    let digit_start = idx;
    let first_digit = *input.get(digit_start)?;
    if !first_digit.is_ascii_digit() {
        return None;
    }
    while let Some(&byte) = input.get(idx) {
        if byte == b'e' {
            break;
        }
        if !byte.is_ascii_digit() {
            return None;
        }
        idx = idx.checked_add(1)?;
    }
    if input.get(idx) != Some(&b'e') {
        return None;
    }
    let digit_count = idx.checked_sub(digit_start)?;
    if digit_count == 0 {
        return None;
    }
    if first_digit == b'0' && (negative || digit_count > 1) {
        return None;
    }
    *cursor = idx.checked_add(1)?;
    Some(())
}

struct ParsedUtPexSlices<'a> {
    added: Option<&'a [u8]>,
    added6: Option<&'a [u8]>,
}

fn parse_root_ut_pex_dict(bencode: &[u8]) -> Option<ParsedUtPexSlices<'_>> {
    if bencode.first() != Some(&b'd') {
        return None;
    }
    let mut cursor: usize = 1;
    let mut stack: Vec<BencodeContainer> = Vec::with_capacity(MAX_BENCODE_NESTING_DEPTH);
    stack.push(BencodeContainer::DictExpectKey);
    let mut added: Option<&[u8]> = None;
    let mut added6: Option<&[u8]> = None;

    while let Some(top) = stack.last().copied() {
        let &byte = bencode.get(cursor)?;
        match top {
            BencodeContainer::List => {
                if byte == b'e' {
                    cursor = cursor.checked_add(1)?;
                    stack.pop();
                    continue;
                }
                parse_value_into_stack(bencode, &mut cursor, &mut stack)?;
            }
            BencodeContainer::DictExpectKey => {
                if byte == b'e' {
                    cursor = cursor.checked_add(1)?;
                    stack.pop();
                    continue;
                }
                let key = parse_bencode_bytes(bencode, &mut cursor)?;
                let is_root = stack.len() == 1;
                let is_root_added = is_root && key == b"added";
                let is_root_added6 = is_root && key == b"added6";
                if let Some(slot) = stack.last_mut() {
                    *slot = BencodeContainer::DictExpectValue {
                        is_root_added,
                        is_root_added6,
                    };
                }
            }
            BencodeContainer::DictExpectValue {
                is_root_added,
                is_root_added6,
            } => {
                if let Some(slot) = stack.last_mut() {
                    *slot = BencodeContainer::DictExpectKey;
                }
                if is_root_added || is_root_added6 {
                    let value = parse_bencode_bytes(bencode, &mut cursor)?;
                    if is_root_added {
                        added = Some(value);
                    } else {
                        added6 = Some(value);
                    }
                } else {
                    parse_value_into_stack(bencode, &mut cursor, &mut stack)?;
                }
            }
        }
    }

    if cursor != bencode.len() {
        return None;
    }
    Some(ParsedUtPexSlices { added, added6 })
}

fn parse_value_into_stack(
    bencode: &[u8],
    cursor: &mut usize,
    stack: &mut Vec<BencodeContainer>,
) -> Option<()> {
    let &byte = bencode.get(*cursor)?;
    match byte {
        b'i' => skip_bencode_integer(bencode, cursor),
        b'l' => {
            if stack.len() >= MAX_BENCODE_NESTING_DEPTH {
                return None;
            }
            *cursor = cursor.checked_add(1)?;
            stack.push(BencodeContainer::List);
            Some(())
        }
        b'd' => {
            if stack.len() >= MAX_BENCODE_NESTING_DEPTH {
                return None;
            }
            *cursor = cursor.checked_add(1)?;
            stack.push(BencodeContainer::DictExpectKey);
            Some(())
        }
        b'0'..=b'9' => {
            let _ = parse_bencode_bytes(bencode, cursor)?;
            Some(())
        }
        _ => None,
    }
}

pub(super) fn decode_ut_pex_message_impl(
    params: DecodeUtPexMessageParams,
    payload: DecodeUtPexMessagePayload<'_>,
) -> DecodeUtPexMessageReturn {
    let raw = payload.raw_frame;
    if raw.len() > usize::from(params.max_pex_message_bytes) {
        return Err(framing_error(
            PexProtocolRefusalReason::FrameExceedsMaxByteLength,
            raw.len(),
        ));
    }

    if raw.len() < BEP10_EXTENSION_HEADER_BYTES
        || raw[0] != BEP10_EXTENDED_MESSAGE_ID
        || raw[1] == BEP10_HANDSHAKE_EXTENSION_ID
    {
        return Err(framing_error(
            PexProtocolRefusalReason::InvalidExtensionHeader,
            raw.len(),
        ));
    }

    let bencode_slice = raw.get(BEP10_EXTENSION_HEADER_BYTES..).ok_or_else(|| {
        framing_error(PexProtocolRefusalReason::InvalidExtensionHeader, raw.len())
    })?;

    let parsed = parse_root_ut_pex_dict(bencode_slice)
        .ok_or_else(|| framing_error(PexProtocolRefusalReason::MalformedBencode, raw.len()))?;

    let mut endpoints = Vec::new();
    if let Some(added) = parsed.added {
        if added.len().checked_rem(COMPACT_IPV4_PEER_BYTES) != Some(0) {
            return Err(framing_error(
                PexProtocolRefusalReason::MalformedCompactPeerList,
                added.len(),
            ));
        }
        for chunk in added.as_chunks::<COMPACT_IPV4_PEER_BYTES>().0 {
            let mut octets = [0_u8; IPV4_OCTET_LENGTH];
            octets.copy_from_slice(&chunk[0..IPV4_OCTET_LENGTH]);
            let port = u16::from_be_bytes([chunk[4], chunk[5]]);
            endpoints.push(CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets,
                port,
            }));
        }
    }

    if let Some(added6) = parsed.added6 {
        if added6.len().checked_rem(COMPACT_IPV6_PEER_BYTES) != Some(0) {
            return Err(framing_error(
                PexProtocolRefusalReason::MalformedCompactPeerList,
                added6.len(),
            ));
        }
        for chunk in added6.as_chunks::<COMPACT_IPV6_PEER_BYTES>().0 {
            let mut octets = [0_u8; IPV6_OCTET_LENGTH];
            octets.copy_from_slice(&chunk[0..IPV6_OCTET_LENGTH]);
            let port = u16::from_be_bytes([chunk[16], chunk[17]]);
            endpoints.push(CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets,
                port,
            }));
        }
    }

    Ok(endpoints)
}
