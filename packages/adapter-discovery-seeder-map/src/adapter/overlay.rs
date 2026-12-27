//! Private runtime Layer-2 overlay-relay resolver [`OverlaySeederMapResolver`] implementing
//! [`ISeederMapOverlayResolver`] with zero network side effects at construction, zero Layer-1
//! raw `ip:port` literals (`BX09`), and zero static seeder snapshots (`BX12`).

use std::net::{Ipv4Addr, Ipv6Addr};

use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerEndpointKind, MAX_RELAY_HINT_URI_BYTES,
    MIN_RELAY_HINT_URI_BYTES, OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint,
};

use crate::error::{
    MalformedLocatorHintParams, SeederMapDiscoveryError, SeederMapLocatorHintRejectReason,
};

use super::interface::{
    ISeederMapOverlayResolver, OverlaySeederMapResolver, OverlaySeederMapResolverParams,
    SeederMapOverlayResolveFuture, SeederMapOverlayResolveParams, SeederMapOverlayResolvePayload,
    SeederMapOverlayResolveReturn,
};

fn extract_uri_host(uri: &str) -> Option<&str> {
    let (_, after_scheme) = uri.split_once("://")?;
    let authority = after_scheme.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, _) = rest.split_once(']')?;
        return Some(host);
    }
    match authority.rsplit_once(':') {
        Some((host, port_str))
            if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(host)
        }
        _ => Some(authority),
    }
}

fn is_raw_ip_relay_uri(uri: &str) -> bool {
    let Some(host) = extract_uri_host(uri) else {
        return true;
    };
    host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok()
}

fn derive_overlay_endpoint_id(
    object_root: MerkleRoot,
    relay_uri: &str,
    ordinal: usize,
) -> [u8; OVERLAY_ENDPOINT_ID_BYTES] {
    let mut id = *object_root.as_bytes();
    let ordinal_byte = u8::try_from(ordinal.rem_euclid(251)).unwrap_or(1_u8);
    for (idx, byte) in relay_uri.as_bytes().iter().enumerate() {
        let slot = idx.rem_euclid(OVERLAY_ENDPOINT_ID_BYTES);
        let mixed = id[slot]
            .wrapping_add(*byte)
            .wrapping_add(ordinal_byte)
            .wrapping_add(1_u8);
        id[slot] = mixed;
    }
    if id == [0_u8; OVERLAY_ENDPOINT_ID_BYTES] {
        id[0] = 1_u8;
    }
    id
}

fn ensure_overlay_only_endpoints(
    endpoints: Vec<CandidatePeerEndpoint>,
) -> SeederMapOverlayResolveReturn {
    for endpoint in &endpoints {
        match endpoint.kind() {
            CandidatePeerEndpointKind::OverlayRelay => {}
            CandidatePeerEndpointKind::Ipv4 | CandidatePeerEndpointKind::Ipv6 => {
                return Err(SeederMapDiscoveryError::malformed_locator_hint(
                    MalformedLocatorHintParams {
                        reason: SeederMapLocatorHintRejectReason::UnsupportedEndpointKind,
                    },
                ));
            }
        }
    }
    Ok(endpoints)
}

impl OverlaySeederMapResolver {
    /// Constructs a private runtime Layer-2 overlay-relay resolver with zero network side effects.
    #[must_use]
    pub fn new(params: OverlaySeederMapResolverParams) -> Self {
        Self {
            overlay_relay_uris: params.overlay_relay_uris,
        }
    }
}

impl ISeederMapOverlayResolver for OverlaySeederMapResolver {
    fn resolve_overlay_peers<'a>(
        &'a self,
        params: SeederMapOverlayResolveParams,
        payload: SeederMapOverlayResolvePayload,
    ) -> SeederMapOverlayResolveFuture<'a> {
        let relay_uris = self.overlay_relay_uris.clone();
        Box::pin(async move {
            if relay_uris.is_empty()
                || params.max_candidates == 0
                || payload.authenticated_locators.is_empty()
            {
                return Ok(Vec::new());
            }

            let mut resolved = Vec::with_capacity(relay_uris.len().min(params.max_candidates));
            for (ordinal, relay_uri) in relay_uris.into_iter().enumerate() {
                if resolved.len() >= params.max_candidates {
                    break;
                }
                if !(MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES).contains(&relay_uri.len())
                    || is_raw_ip_relay_uri(&relay_uri)
                {
                    return Err(SeederMapDiscoveryError::malformed_locator_hint(
                        MalformedLocatorHintParams {
                            reason: SeederMapLocatorHintRejectReason::UnsupportedEndpointKind,
                        },
                    ));
                }
                let endpoint_id =
                    derive_overlay_endpoint_id(payload.object_root, &relay_uri, ordinal);
                resolved.push(CandidatePeerEndpoint::OverlayRelay(
                    OverlayRelayPeerEndpoint {
                        endpoint_id,
                        relay_uri,
                    },
                ));
            }
            ensure_overlay_only_endpoints(resolved)
        })
    }
}
