//! IANA IPv4/IPv6 reachability classifiers, [`CandidatePeerEndpoint`] policy enforcement, and canonical BitTorrent v1
//! magnet, trackerless relay-hint, and overlay-relay URI validators.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::interface::{
    BTIH_V1_BYTE_LENGTH, BTIH_V1_HEX_LENGTH, CandidatePeerEndpoint, CandidatePeerEndpointKind,
    CandidatePeerPolicy, CandidatePeerPolicyCheckReturn, IPV4_OCTET_LENGTH,
    InternalParsedAuthorityReturn, InternalUnitReturn, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
    MAGNET_BTIH_PREFIX, MAX_MAGNET_URI_BYTES, MAX_RELAY_HINT_URI_BYTES, MIN_MAGNET_URI_BYTES,
    MIN_RELAY_HINT_URI_BYTES, OVERLAY_ENDPOINT_ID_BYTES, ParsedUriAuthority, PeerIpReachability,
    SwarmLocatorsError,
};

impl Ipv4PeerEndpoint {
    /// Classifies `self.octets` into [`PeerIpReachability`] across IANA loopback, RFC 1918/3927 private/LAN,
    /// special-purpose bogon, and global-unicast IPv4 ranges.
    #[must_use]
    pub const fn reachability(self) -> PeerIpReachability {
        let [a, b, c, _d] = self.octets;
        if a == 127 {
            return PeerIpReachability::Loopback;
        }
        if a == 10
            || (a == 172 && (b & 0xF0) == 16)
            || (a == 192 && b == 168)
            || (a == 169 && b == 254)
        {
            return PeerIpReachability::PrivateOrLan;
        }
        if a == 0
            || (a == 100 && (b & 0xC0) == 64)
            || (a == 192 && b == 0 && c == 0)
            || (a == 192 && b == 0 && c == 2)
            || (a == 192 && b == 88 && c == 99)
            || (a == 198 && (b & 0xFE) == 18)
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113)
            || (a & 0xF0) == 224
            || (a & 0xF0) == 240
        {
            return PeerIpReachability::Bogon;
        }
        PeerIpReachability::GlobalUnicast
    }
}

impl Ipv6PeerEndpoint {
    /// Classifies `self.octets` into [`PeerIpReachability`] across `::1`, `fc00::/7`, `fe80::/10`, allocated
    /// `2000::/3` outside special-purpose exclusions, and bogon/unallocated IPv6 blocks.
    #[must_use]
    pub const fn reachability(self) -> PeerIpReachability {
        let oct = self.octets;
        if matches!(oct, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) {
            return PeerIpReachability::Loopback;
        }
        if (oct[0] & 0xFE) == 0xFC || (oct[0] == 0xFE && (oct[1] & 0xC0) == 0x80) {
            return PeerIpReachability::PrivateOrLan;
        }
        if (oct[0] & 0xE0) == 0x20 {
            let is_2001_23 = oct[0] == 0x20 && oct[1] == 0x01 && (oct[2] & 0xFE) == 0x00;
            let is_2001_20_28 =
                oct[0] == 0x20 && oct[1] == 0x01 && oct[2] == 0x00 && (oct[3] & 0xF0) == 0x20;
            let is_2001_db8_32 =
                oct[0] == 0x20 && oct[1] == 0x01 && oct[2] == 0x0D && oct[3] == 0xB8;
            let is_2002_16 = oct[0] == 0x20 && oct[1] == 0x02;
            let is_3fff_20 = oct[0] == 0x3F && oct[1] == 0xFF && (oct[2] & 0xF0) == 0x00;
            if is_2001_23 || is_2001_20_28 || is_2001_db8_32 || is_2002_16 || is_3fff_20 {
                return PeerIpReachability::Bogon;
            }
            return PeerIpReachability::GlobalUnicast;
        }
        PeerIpReachability::Bogon
    }
}

pub(super) const fn reachability_admitted_by_policy(
    reachability: PeerIpReachability,
    policy: CandidatePeerPolicy,
) -> bool {
    match policy {
        CandidatePeerPolicy::ObservedUnfiltered => true,
        CandidatePeerPolicy::LocalNetworkAdmitted => match reachability {
            PeerIpReachability::GlobalUnicast
            | PeerIpReachability::PrivateOrLan
            | PeerIpReachability::Loopback => true,
            PeerIpReachability::Bogon => false,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted => match reachability {
            PeerIpReachability::GlobalUnicast => true,
            PeerIpReachability::PrivateOrLan
            | PeerIpReachability::Loopback
            | PeerIpReachability::Bogon => false,
        },
    }
}

impl CandidatePeerEndpoint {
    /// Projects the [`CandidatePeerEndpointKind`] of this peer endpoint.
    #[must_use]
    pub const fn kind(&self) -> CandidatePeerEndpointKind {
        match self {
            Self::Ipv4(_) => CandidatePeerEndpointKind::Ipv4,
            Self::Ipv6(_) => CandidatePeerEndpointKind::Ipv6,
            Self::OverlayRelay(_) => CandidatePeerEndpointKind::OverlayRelay,
        }
    }

    /// Evaluates whether this endpoint satisfies `policy`.
    pub fn satisfies_policy(&self, policy: CandidatePeerPolicy) -> CandidatePeerPolicyCheckReturn {
        if policy == CandidatePeerPolicy::ObservedUnfiltered {
            if let Self::OverlayRelay(overlay) = self {
                let byte_length = overlay.relay_uri.len();
                if !(MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES).contains(&byte_length) {
                    return Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length });
                }
            }
            return Ok(self.kind());
        }

        match self {
            Self::Ipv4(ep) => {
                if ep.port == 0 {
                    return Err(SwarmLocatorsError::ZeroPeerPort);
                }
                let actual_reachability = ep.reachability();
                if !reachability_admitted_by_policy(actual_reachability, policy) {
                    return Err(SwarmLocatorsError::DisallowedPeerIpReachability {
                        policy,
                        actual_reachability,
                    });
                }
                Ok(CandidatePeerEndpointKind::Ipv4)
            }
            Self::Ipv6(ep) => {
                if ep.port == 0 {
                    return Err(SwarmLocatorsError::ZeroPeerPort);
                }
                let actual_reachability = ep.reachability();
                if !reachability_admitted_by_policy(actual_reachability, policy) {
                    return Err(SwarmLocatorsError::DisallowedPeerIpReachability {
                        policy,
                        actual_reachability,
                    });
                }
                Ok(CandidatePeerEndpointKind::Ipv6)
            }
            Self::OverlayRelay(overlay) => {
                if overlay.endpoint_id == [0_u8; OVERLAY_ENDPOINT_ID_BYTES] {
                    return Err(SwarmLocatorsError::AllZeroOverlayEndpointId);
                }
                validate_overlay_relay_uri_for_admitted_policy(&overlay.relay_uri, policy)?;
                Ok(CandidatePeerEndpointKind::OverlayRelay)
            }
        }
    }
}

fn is_printable_fragment_free_ascii(text: &str) -> bool {
    text.as_bytes()
        .iter()
        .all(|&b| (0x21..=0x7E).contains(&b) && b != b'#')
}

fn strip_allowed_relay_scheme(uri: &str) -> Option<&str> {
    uri.strip_prefix("https://")
        .or_else(|| uri.strip_prefix("quic://"))
        .or_else(|| uri.strip_prefix("iroh://"))
}

fn parse_non_zero_port_no_leading_zero(port_str: &str) -> Option<u16> {
    let bytes = port_str.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 || bytes[0] == b'0' {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let parsed = port_str.parse::<u16>().ok()?;
    if parsed == 0 {
        return None;
    }
    Some(parsed)
}

fn split_authority_from_remainder(after_scheme: &str) -> &str {
    match after_scheme.find(['/', '?']) {
        Some(idx) => &after_scheme[..idx],
        None => after_scheme,
    }
}

fn parse_host_and_optional_port<'a>(
    authority: &'a str,
    err_fn: fn(usize) -> SwarmLocatorsError,
    full_byte_len: usize,
) -> InternalParsedAuthorityReturn<'a> {
    if authority.is_empty() || authority.contains('@') {
        return Err(err_fn(full_byte_len));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, after_close)) = after_open.split_once(']') else {
            return Err(err_fn(full_byte_len));
        };
        if host.is_empty() || host.contains('[') || host.contains(']') {
            return Err(err_fn(full_byte_len));
        }
        let port = if after_close.is_empty() {
            None
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            let Some(p) = parse_non_zero_port_no_leading_zero(port_str) else {
                return Err(err_fn(full_byte_len));
            };
            Some(p)
        } else {
            return Err(err_fn(full_byte_len));
        };
        return Ok(ParsedUriAuthority {
            host,
            bracketed_ipv6: true,
            port,
        });
    }

    if authority.contains('[') || authority.contains(']') {
        return Err(err_fn(full_byte_len));
    }
    match authority.split_once(':') {
        None => Ok(ParsedUriAuthority {
            host: authority,
            bracketed_ipv6: false,
            port: None,
        }),
        Some((host, port_str)) => {
            if host.is_empty() || port_str.contains(':') {
                return Err(err_fn(full_byte_len));
            }
            let Some(port) = parse_non_zero_port_no_leading_zero(port_str) else {
                return Err(err_fn(full_byte_len));
            };
            Ok(ParsedUriAuthority {
                host,
                bracketed_ipv6: false,
                port: Some(port),
            })
        }
    }
}

fn is_valid_dns_hostname(host: &str, require_global_multi_label: bool) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if !host
        .as_bytes()
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    if !host.as_bytes().iter().any(u8::is_ascii_lowercase) {
        return false;
    }
    let mut label_count = 0_usize;
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        let Some(next_count) = label_count.checked_add(1_usize) else {
            return false;
        };
        label_count = next_count;
        last_label = label;
    }
    if !last_label.as_bytes().iter().any(u8::is_ascii_lowercase) {
        return false;
    }
    if require_global_multi_label
        && (label_count < 2
            || host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local"))
    {
        return false;
    }
    true
}

pub(super) fn validate_overlay_relay_uri_for_admitted_policy(
    relay_uri: &str,
    policy: CandidatePeerPolicy,
) -> InternalUnitReturn {
    let byte_length = relay_uri.len();
    if !(MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES).contains(&byte_length)
        || !is_printable_fragment_free_ascii(relay_uri)
    {
        return Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length });
    }
    let Some(after_scheme) = strip_allowed_relay_scheme(relay_uri) else {
        return Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length });
    };
    let authority = split_authority_from_remainder(after_scheme);
    let parsed = parse_host_and_optional_port(
        authority,
        |len| SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: len },
        byte_length,
    )?;
    let _ = parsed.port;

    if parsed.bracketed_ipv6 {
        let Ok(ipv6_addr) = Ipv6Addr::from_str(parsed.host) else {
            return Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length });
        };
        let reachability = Ipv6PeerEndpoint {
            octets: ipv6_addr.octets(),
            port: 443,
        }
        .reachability();
        if !reachability_admitted_by_policy(reachability, policy) {
            return Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length });
        }
        return Ok(());
    }

    if let Ok(ipv4_addr) = Ipv4Addr::from_str(parsed.host) {
        let reachability = Ipv4PeerEndpoint {
            octets: ipv4_addr.octets(),
            port: 443,
        }
        .reachability();
        if !reachability_admitted_by_policy(reachability, policy) {
            return Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length });
        }
        return Ok(());
    }

    let require_global_multi_label = policy == CandidatePeerPolicy::GlobalUnicastAdmitted;
    if !is_valid_dns_hostname(parsed.host, require_global_multi_label) {
        return Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length });
    }
    Ok(())
}

fn is_valid_uri_scheme_token(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
}

fn is_raw_ipv4_dotted_quad(host: &str) -> bool {
    if Ipv4Addr::from_str(host).is_ok() {
        return true;
    }
    let mut parts = 0_usize;
    for part in host.split('.') {
        if part.is_empty() || part.len() > 3 || !part.as_bytes().iter().all(u8::is_ascii_digit) {
            return false;
        }
        let Ok(val) = part.parse::<u16>() else {
            return false;
        };
        if val > 255 {
            return false;
        }
        let Some(next_parts) = parts.checked_add(1_usize) else {
            return false;
        };
        parts = next_parts;
    }
    parts == IPV4_OCTET_LENGTH
}

fn uri_carries_raw_ip_authority(candidate_uri: &str) -> bool {
    let Some((scheme, after_scheme)) = candidate_uri.split_once("://") else {
        return false;
    };
    if !is_valid_uri_scheme_token(scheme) {
        return false;
    }
    let raw_authority = split_authority_from_remainder(after_scheme);
    let authority = match raw_authority.rsplit_once('@') {
        Some((_userinfo, host_port)) => host_port,
        None => raw_authority,
    };
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, _after_close)) = after_open.split_once(']') else {
            return false;
        };
        let ip_part = match inside.split_once('%') {
            Some((addr_part, _zone)) => addr_part,
            None => inside,
        };
        return Ipv6Addr::from_str(ip_part).is_ok();
    }
    let host = match authority.split_once(':') {
        Some((h, _p)) => h,
        None => authority,
    };
    is_raw_ipv4_dotted_quad(host)
}

const fn decode_any_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0' => Some(0_u8),
        b'1' => Some(1_u8),
        b'2' => Some(2_u8),
        b'3' => Some(3_u8),
        b'4' => Some(4_u8),
        b'5' => Some(5_u8),
        b'6' => Some(6_u8),
        b'7' => Some(7_u8),
        b'8' => Some(8_u8),
        b'9' => Some(9_u8),
        b'a' | b'A' => Some(10_u8),
        b'b' | b'B' => Some(11_u8),
        b'c' | b'C' => Some(12_u8),
        b'd' | b'D' => Some(13_u8),
        b'e' | b'E' => Some(14_u8),
        b'f' | b'F' => Some(15_u8),
        _ => None,
    }
}

const fn decode_lowercase_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0' => Some(0_u8),
        b'1' => Some(1_u8),
        b'2' => Some(2_u8),
        b'3' => Some(3_u8),
        b'4' => Some(4_u8),
        b'5' => Some(5_u8),
        b'6' => Some(6_u8),
        b'7' => Some(7_u8),
        b'8' => Some(8_u8),
        b'9' => Some(9_u8),
        b'a' => Some(10_u8),
        b'b' => Some(11_u8),
        b'c' => Some(12_u8),
        b'd' => Some(13_u8),
        b'e' => Some(14_u8),
        b'f' => Some(15_u8),
        _ => None,
    }
}

fn percent_decode_ascii_if_present(value: &str) -> Option<String> {
    if !value.contains('%') {
        return None;
    }
    let mut rest = value.as_bytes();
    let mut decoded = Vec::with_capacity(rest.len());
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%'
            && let Some((&h1, after_h1)) = tail.split_first()
            && let Some((&h2, after_h2)) = after_h1.split_first()
            && let (Some(hi), Some(lo)) = (decode_any_hex_nibble(h1), decode_any_hex_nibble(h2))
            && let Some(combined) = hi.checked_mul(16_u8).and_then(|v| v.checked_add(lo))
        {
            decoded.push(combined);
            rest = after_h2;
            continue;
        }
        decoded.push(first);
        rest = tail;
    }
    String::from_utf8(decoded).ok()
}

pub(super) fn validate_bittorrent_v1_magnet(
    btih: [u8; BTIH_V1_BYTE_LENGTH],
    magnet_uri: &str,
) -> InternalUnitReturn {
    if btih == [0_u8; BTIH_V1_BYTE_LENGTH] {
        return Err(SwarmLocatorsError::AllZeroBtih);
    }
    let byte_length = magnet_uri.len();
    if !(MIN_MAGNET_URI_BYTES..=MAX_MAGNET_URI_BYTES).contains(&byte_length)
        || !is_printable_fragment_free_ascii(magnet_uri)
    {
        return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
    }
    let Some(after_prefix) = magnet_uri.strip_prefix(MAGNET_BTIH_PREFIX) else {
        return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
    };
    let Some(hex_slice) = after_prefix.as_bytes().get(..BTIH_V1_HEX_LENGTH) else {
        return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
    };
    let mut parsed_btih = [0_u8; BTIH_V1_BYTE_LENGTH];
    for (&[hi_char, lo_char], out_byte) in hex_slice
        .as_chunks::<2>()
        .0
        .iter()
        .zip(parsed_btih.iter_mut())
    {
        let (Some(hi), Some(lo)) = (
            decode_lowercase_hex_nibble(hi_char),
            decode_lowercase_hex_nibble(lo_char),
        ) else {
            return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
        };
        let Some(combined) = hi.checked_mul(16_u8).and_then(|v| v.checked_add(lo)) else {
            return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
        };
        *out_byte = combined;
    }

    let query_tail = &after_prefix[BTIH_V1_HEX_LENGTH..];
    if !query_tail.is_empty() {
        let Some(params_tail) = query_tail.strip_prefix('&') else {
            return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
        };
        for segment in params_tail.split('&') {
            let Some((key, value)) = segment.split_once('=') else {
                return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
            };
            if key.is_empty()
                || value.is_empty()
                || !key
                    .as_bytes()
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            {
                return Err(SwarmLocatorsError::InvalidMagnetUri { byte_length });
            }
        }
    }

    if parsed_btih != btih {
        return Err(SwarmLocatorsError::MagnetBtihMismatch);
    }

    if let Some(params_tail) = query_tail.strip_prefix('&') {
        for segment in params_tail.split('&') {
            if let Some((key, value)) = segment.split_once('=') {
                if key.eq_ignore_ascii_case("x.pe") || uri_carries_raw_ip_authority(value) {
                    return Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator);
                }
                if let Some(decoded_val) = percent_decode_ascii_if_present(value)
                    && uri_carries_raw_ip_authority(&decoded_val)
                {
                    return Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn validate_merkle_stream_relay_hint(relay_hint_uri: &str) -> InternalUnitReturn {
    let byte_length = relay_hint_uri.len();
    if !(MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES).contains(&byte_length)
        || !is_printable_fragment_free_ascii(relay_hint_uri)
    {
        return Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length });
    }
    if uri_carries_raw_ip_authority(relay_hint_uri) {
        return Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator);
    }
    let Some(after_scheme) = strip_allowed_relay_scheme(relay_hint_uri) else {
        return Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length });
    };
    let authority = split_authority_from_remainder(after_scheme);
    let parsed = parse_host_and_optional_port(
        authority,
        |len| SwarmLocatorsError::InvalidRelayHintUri { byte_length: len },
        byte_length,
    )?;
    let _ = parsed.port;
    if parsed.bracketed_ipv6 || !is_valid_dns_hostname(parsed.host, false) {
        return Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length });
    }
    Ok(())
}
