//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use crate::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    build_deployment_id, build_parameter_set_digest,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    BTIH_V1_BYTE_LENGTH, BTIH_V1_HEX_LENGTH, CandidatePeerDeduplicationKey, CandidatePeerEndpoint,
    CandidatePeerPolicy, DiscoverySourceId, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH, Ipv4PeerEndpoint,
    Ipv6PeerEndpoint, MAGNET_BTIH_PREFIX, OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint,
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorScope,
};
use super::interface_products::{
    BitTorrentV1LocatorView, CandidatePeerForm, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DecodeCandidatePeerParams,
    DecodeCandidatePeerSuccessReturn, DecodeSwarmLocatorParams, DecodeSwarmLocatorSuccessReturn,
    MerkleStreamLocatorView, SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

pub(super) const DEFAULT_IPV4_GLOBAL_OCTETS: [u8; IPV4_OCTET_LENGTH] = [1, 1, 1, 1];
pub(super) const DEFAULT_IPV6_GLOBAL_OCTETS: [u8; IPV6_OCTET_LENGTH] = [
    0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x11,
];
pub(super) const DEFAULT_PEER_PORT: u16 = 6_881;
pub(super) const DEFAULT_OVERLAY_ENDPOINT_BYTE: u8 = 0x42;
pub(super) const DEFAULT_OVERLAY_RELAY_URI: &str = "https://relay.chaintorrent.example:443";
pub(super) const DEFAULT_BTIH_FILL_BYTE: u8 = 0x3A;
pub(super) const DEFAULT_SAMPLE_SEED: [u8; 32] = [0x53_u8; 32];

const LOWERCASE_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) fn format_canonical_magnet_for_btih(
    btih: [u8; BTIH_V1_BYTE_LENGTH],
    query_suffix: &str,
) -> String {
    let mut out = String::with_capacity(
        MAGNET_BTIH_PREFIX
            .len()
            .saturating_add(BTIH_V1_HEX_LENGTH)
            .saturating_add(query_suffix.len()),
    );
    out.push_str(MAGNET_BTIH_PREFIX);
    for byte in btih {
        let high = LOWERCASE_HEX_DIGITS[usize::from(byte.wrapping_shr(4))];
        let low = LOWERCASE_HEX_DIGITS[usize::from(byte & 0x0F_u8)];
        out.push(char::from(high));
        out.push(char::from(low));
    }
    out.push_str(query_suffix);
    out
}

fn try_extract_btih_from_magnet_prefix(magnet_uri: &str) -> Option<[u8; BTIH_V1_BYTE_LENGTH]> {
    let rest = magnet_uri.strip_prefix(MAGNET_BTIH_PREFIX)?;
    let hex_bytes = rest.as_bytes().get(..BTIH_V1_HEX_LENGTH)?;
    let mut btih = [0_u8; BTIH_V1_BYTE_LENGTH];
    for (&[hi_char, lo_char], slot) in hex_bytes.as_chunks::<2>().0.iter().zip(btih.iter_mut()) {
        let hi = decode_lower_hex_nibble(hi_char)?;
        let lo = decode_lower_hex_nibble(lo_char)?;
        *slot = hi.checked_mul(16_u8)?.checked_add(lo)?;
    }
    if btih == [0_u8; BTIH_V1_BYTE_LENGTH] {
        return None;
    }
    Some(btih)
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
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

/// Optional field overrides for [`build_ipv4_peer_endpoint`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Ipv4PeerEndpointOverrides {
    /// Optional replacement `4`-byte IPv4 address octets.
    pub octets: Option<[u8; IPV4_OCTET_LENGTH]>,
    /// Optional replacement transport port.
    pub port: Option<u16>,
}

/// Builds a valid [`Ipv4PeerEndpoint`] defaulting to global unicast `1.1.1.1:6881`.
pub fn build_ipv4_peer_endpoint(overrides: Ipv4PeerEndpointOverrides) -> Ipv4PeerEndpoint {
    Ipv4PeerEndpoint {
        octets: overrides.octets.unwrap_or(DEFAULT_IPV4_GLOBAL_OCTETS),
        port: overrides.port.unwrap_or(DEFAULT_PEER_PORT),
    }
}

/// Optional field overrides for [`build_ipv6_peer_endpoint`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Ipv6PeerEndpointOverrides {
    /// Optional replacement `16`-byte IPv6 address octets.
    pub octets: Option<[u8; IPV6_OCTET_LENGTH]>,
    /// Optional replacement transport port.
    pub port: Option<u16>,
}

/// Builds a valid [`Ipv6PeerEndpoint`] defaulting to global unicast `[2606:4700:4700::1111]:6881`.
pub fn build_ipv6_peer_endpoint(overrides: Ipv6PeerEndpointOverrides) -> Ipv6PeerEndpoint {
    Ipv6PeerEndpoint {
        octets: overrides.octets.unwrap_or(DEFAULT_IPV6_GLOBAL_OCTETS),
        port: overrides.port.unwrap_or(DEFAULT_PEER_PORT),
    }
}

/// Optional field overrides for [`build_overlay_relay_peer_endpoint`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct OverlayRelayPeerEndpointOverrides {
    /// Optional replacement `64`-byte overlay endpoint identifier.
    pub endpoint_id: Option<[u8; OVERLAY_ENDPOINT_ID_BYTES]>,
    /// Optional replacement overlay relay URI.
    pub relay_uri: Option<String>,
}

/// Builds a valid [`OverlayRelayPeerEndpoint`] satisfying all candidate-peer policies.
pub fn build_overlay_relay_peer_endpoint(
    overrides: OverlayRelayPeerEndpointOverrides,
) -> OverlayRelayPeerEndpoint {
    OverlayRelayPeerEndpoint {
        endpoint_id: overrides
            .endpoint_id
            .unwrap_or([DEFAULT_OVERLAY_ENDPOINT_BYTE; OVERLAY_ENDPOINT_ID_BYTES]),
        relay_uri: overrides
            .relay_uri
            .unwrap_or_else(|| String::from(DEFAULT_OVERLAY_RELAY_URI)),
    }
}

/// Optional field overrides for [`build_candidate_peer_deduplication_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CandidatePeerDeduplicationKeyOverrides {
    /// Optional replacement target `object_root`.
    pub object_root: Option<crate::merkle_commitment::MerkleRoot>,
    /// Optional replacement candidate peer `endpoint`.
    pub endpoint: Option<CandidatePeerEndpoint>,
}

/// Builds a valid [`CandidatePeerDeduplicationKey`] with documented defaults.
pub fn build_candidate_peer_deduplication_key(
    overrides: CandidatePeerDeduplicationKeyOverrides,
) -> CandidatePeerDeduplicationKey {
    CandidatePeerDeduplicationKey {
        object_root: overrides
            .object_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        endpoint: overrides.endpoint.unwrap_or_else(|| {
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                Ipv4PeerEndpointOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_bit_torrent_v1_locator_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BitTorrentV1LocatorViewOverrides {
    /// Optional replacement `20`-byte SHA-1 BitTorrent v1 infohash.
    pub btih: Option<[u8; BTIH_V1_BYTE_LENGTH]>,
    /// Optional replacement canonical magnet URI.
    pub magnet_uri: Option<String>,
}

/// Builds a valid [`BitTorrentV1LocatorView`] keeping `btih` and `magnet_uri` consistent by default.
pub fn build_bit_torrent_v1_locator_view(
    overrides: BitTorrentV1LocatorViewOverrides,
) -> BitTorrentV1LocatorView {
    match (overrides.btih, overrides.magnet_uri) {
        (Some(btih), Some(magnet_uri)) => BitTorrentV1LocatorView { btih, magnet_uri },
        (Some(btih), None) => BitTorrentV1LocatorView {
            btih,
            magnet_uri: format_canonical_magnet_for_btih(btih, ""),
        },
        (None, Some(magnet_uri)) => {
            let btih = try_extract_btih_from_magnet_prefix(&magnet_uri)
                .unwrap_or([DEFAULT_BTIH_FILL_BYTE; BTIH_V1_BYTE_LENGTH]);
            BitTorrentV1LocatorView { btih, magnet_uri }
        }
        (None, None) => {
            let btih = [DEFAULT_BTIH_FILL_BYTE; BTIH_V1_BYTE_LENGTH];
            BitTorrentV1LocatorView {
                btih,
                magnet_uri: format_canonical_magnet_for_btih(btih, ""),
            }
        }
    }
}

/// Optional field overrides for [`build_merkle_stream_locator_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct MerkleStreamLocatorViewOverrides {
    /// Optional replacement `relay_hint_uri`.
    pub relay_hint_uri: Option<Option<String>>,
}

/// Builds a valid [`MerkleStreamLocatorView`] defaulting to `Some("https://relay.chaintorrent.example:443")`.
pub fn build_merkle_stream_locator_view(
    overrides: MerkleStreamLocatorViewOverrides,
) -> MerkleStreamLocatorView {
    MerkleStreamLocatorView {
        relay_hint_uri: overrides
            .relay_hint_uri
            .unwrap_or_else(|| Some(String::from(DEFAULT_OVERLAY_RELAY_URI))),
    }
}

pub(super) fn default_locator_target_for_scope_and_scheme(
    scope: SwarmLocatorScope,
    scheme_id: CommitmentSchemeId,
) -> SwarmLocatorTargetView {
    let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(scheme_id),
        bytes: None,
    });
    match scope {
        SwarmLocatorScope::RootOnly => SwarmLocatorTargetView::RootOnly { object_root },
        SwarmLocatorScope::DeploymentCiphertext => SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            object_root,
        },
        SwarmLocatorScope::DeploymentSidecar => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            parameter_set_digest: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ),
            object_root,
        },
    }
}

pub(super) fn default_locator_payload_for_kind(
    locator_kind: SwarmLocatorKind,
) -> SwarmLocatorPayloadView {
    match locator_kind {
        SwarmLocatorKind::BitTorrentV1 => SwarmLocatorPayloadView::BitTorrentV1(
            build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides::default()),
        ),
        SwarmLocatorKind::MerkleStreamNative => SwarmLocatorPayloadView::MerkleStreamNative(
            build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides::default()),
        ),
    }
}

pub(super) fn default_locator_view_for_form(form: SwarmLocatorForm) -> SwarmLocatorView {
    SwarmLocatorView {
        target: default_locator_target_for_scope_and_scheme(form.scope(), form.scheme_id()),
        addressing: default_locator_payload_for_kind(form.locator_kind()),
    }
}

/// Optional field overrides for [`build_swarm_locator_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmLocatorViewOverrides {
    /// Optional replacement [`SwarmLocatorTargetView`].
    pub target: Option<SwarmLocatorTargetView>,
    /// Optional replacement [`SwarmLocatorPayloadView`].
    pub addressing: Option<SwarmLocatorPayloadView>,
}

/// Builds a valid [`SwarmLocatorView`] defaulting to `BitTorrentV1RootOnly` under `CtMerkle512_4kV1`.
pub fn build_swarm_locator_view(overrides: SwarmLocatorViewOverrides) -> SwarmLocatorView {
    SwarmLocatorView {
        target: overrides.target.unwrap_or_else(|| {
            default_locator_target_for_scope_and_scheme(
                SwarmLocatorScope::RootOnly,
                CommitmentSchemeId::CtMerkle512_4kV1,
            )
        }),
        addressing: overrides
            .addressing
            .unwrap_or_else(|| default_locator_payload_for_kind(SwarmLocatorKind::BitTorrentV1)),
    }
}

pub(super) const DEFAULT_SWARM_LOCATOR_FORM: SwarmLocatorForm =
    SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

/// Optional field overrides for [`build_swarm_locator_product_constructor_params`] and [`build_swarm_locator_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmLocatorProductConstructorParamsOverrides {
    /// Optional replacement [`SwarmLocatorForm`].
    pub form: Option<SwarmLocatorForm>,
    /// Optional replacement [`SwarmLocatorView`].
    pub view: Option<SwarmLocatorView>,
}

/// Builds valid [`SwarmLocatorProductConstructorParams`] matching `form`.
pub fn build_swarm_locator_product_constructor_params(
    overrides: SwarmLocatorProductConstructorParamsOverrides,
) -> SwarmLocatorProductConstructorParams {
    let form = overrides.form.unwrap_or(DEFAULT_SWARM_LOCATOR_FORM);
    let view = overrides
        .view
        .unwrap_or_else(|| default_locator_view_for_form(form));
    SwarmLocatorProductConstructorParams { form, view }
}

/// Builds a valid real [`SwarmLocatorProduct`] via [`SwarmLocatorProduct::try_new`].
pub fn build_swarm_locator_product(
    overrides: SwarmLocatorProductConstructorParamsOverrides,
) -> SwarmLocatorProduct {
    SwarmLocatorProduct::try_new(build_swarm_locator_product_constructor_params(overrides))
        .expect("built SwarmLocatorProductConstructorParams satisfy SwarmLocatorProduct invariants")
}

/// Optional field overrides for [`build_decode_swarm_locator_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeSwarmLocatorParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<SwarmLocatorForm>,
}

/// Builds [`DecodeSwarmLocatorParams`] with documented defaults.
pub fn build_decode_swarm_locator_params(
    overrides: DecodeSwarmLocatorParamsOverrides,
) -> DecodeSwarmLocatorParams {
    DecodeSwarmLocatorParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DEFAULT_SWARM_LOCATOR_FORM),
    }
}

/// Optional field overrides for [`build_decode_swarm_locator_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeSwarmLocatorSuccessReturnOverrides {
    /// Optional replacement decoded [`SwarmLocatorView`].
    pub view: Option<SwarmLocatorView>,
}

/// Builds [`DecodeSwarmLocatorSuccessReturn`] with documented defaults.
pub fn build_decode_swarm_locator_success_return(
    overrides: DecodeSwarmLocatorSuccessReturnOverrides,
) -> DecodeSwarmLocatorSuccessReturn {
    DecodeSwarmLocatorSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_swarm_locator_view(SwarmLocatorViewOverrides::default())),
    }
}

pub(super) const DEFAULT_CANDIDATE_PEER_FORM: CandidatePeerForm =
    CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };

pub(super) fn default_candidate_peer_view_for_form(form: CandidatePeerForm) -> CandidatePeerView {
    let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(form.scheme_id()),
        bytes: None,
    });
    let endpoint = match form.policy() {
        CandidatePeerPolicy::ObservedUnfiltered
        | CandidatePeerPolicy::LocalNetworkAdmitted
        | CandidatePeerPolicy::GlobalUnicastAdmitted => CandidatePeerEndpoint::Ipv4(
            build_ipv4_peer_endpoint(Ipv4PeerEndpointOverrides::default()),
        ),
    };
    CandidatePeerView {
        source_id: DiscoverySourceId::Dht,
        object_root,
        endpoint,
    }
}

/// Optional field overrides for [`build_candidate_peer_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CandidatePeerViewOverrides {
    /// Optional replacement [`DiscoverySourceId`].
    pub source_id: Option<DiscoverySourceId>,
    /// Optional replacement target `object_root`.
    pub object_root: Option<crate::merkle_commitment::MerkleRoot>,
    /// Optional replacement [`CandidatePeerEndpoint`].
    pub endpoint: Option<CandidatePeerEndpoint>,
}

/// Builds a valid [`CandidatePeerView`] defaulting to `DiscoverySourceId::Dht`, `CtMerkle512_4kV1`, and `1.1.1.1:6881`.
pub fn build_candidate_peer_view(overrides: CandidatePeerViewOverrides) -> CandidatePeerView {
    CandidatePeerView {
        source_id: overrides.source_id.unwrap_or(DiscoverySourceId::Dht),
        object_root: overrides
            .object_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        endpoint: overrides.endpoint.unwrap_or_else(|| {
            CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                Ipv4PeerEndpointOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_candidate_peer_product_constructor_params`] and [`build_candidate_peer_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CandidatePeerProductConstructorParamsOverrides {
    /// Optional replacement [`CandidatePeerForm`].
    pub form: Option<CandidatePeerForm>,
    /// Optional replacement [`CandidatePeerView`].
    pub view: Option<CandidatePeerView>,
}

/// Builds valid [`CandidatePeerProductConstructorParams`] matching `form`.
pub fn build_candidate_peer_product_constructor_params(
    overrides: CandidatePeerProductConstructorParamsOverrides,
) -> CandidatePeerProductConstructorParams {
    let form = overrides.form.unwrap_or(DEFAULT_CANDIDATE_PEER_FORM);
    let view = overrides
        .view
        .unwrap_or_else(|| default_candidate_peer_view_for_form(form));
    CandidatePeerProductConstructorParams { form, view }
}

/// Builds a valid real [`CandidatePeerProduct`] via [`CandidatePeerProduct::try_new`].
pub fn build_candidate_peer_product(
    overrides: CandidatePeerProductConstructorParamsOverrides,
) -> CandidatePeerProduct {
    CandidatePeerProduct::try_new(build_candidate_peer_product_constructor_params(overrides))
        .expect(
            "built CandidatePeerProductConstructorParams satisfy CandidatePeerProduct invariants",
        )
}

/// Optional field overrides for [`build_decode_candidate_peer_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeCandidatePeerParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<CandidatePeerForm>,
}

/// Builds [`DecodeCandidatePeerParams`] with documented defaults.
pub fn build_decode_candidate_peer_params(
    overrides: DecodeCandidatePeerParamsOverrides,
) -> DecodeCandidatePeerParams {
    DecodeCandidatePeerParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DEFAULT_CANDIDATE_PEER_FORM),
    }
}

/// Optional field overrides for [`build_decode_candidate_peer_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeCandidatePeerSuccessReturnOverrides {
    /// Optional replacement decoded [`CandidatePeerView`].
    pub view: Option<CandidatePeerView>,
}

/// Builds [`DecodeCandidatePeerSuccessReturn`] with documented defaults.
pub fn build_decode_candidate_peer_success_return(
    overrides: DecodeCandidatePeerSuccessReturnOverrides,
) -> DecodeCandidatePeerSuccessReturn {
    DecodeCandidatePeerSuccessReturn {
        view: overrides
            .view
            .unwrap_or_else(|| build_candidate_peer_view(CandidatePeerViewOverrides::default())),
    }
}

/// Deterministic seeded sample-batch parameters for [`super::build_swarm_locator_form_samples`] and
/// [`super::build_candidate_peer_form_samples`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SwarmFormSampleParams {
    /// Number of seeded `proptest` interior instances appended after deterministic boundary cases.
    pub seeded_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` sample generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_swarm_form_sample_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SwarmFormSampleParamsOverrides {
    /// Optional replacement `seeded_cases`.
    pub seeded_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`SwarmFormSampleParams`] with documented defaults (`4` seeded cases).
pub fn build_swarm_form_sample_params(
    overrides: SwarmFormSampleParamsOverrides,
) -> SwarmFormSampleParams {
    SwarmFormSampleParams {
        seeded_cases: overrides.seeded_cases.unwrap_or(4),
        seed: overrides.seed.unwrap_or(DEFAULT_SAMPLE_SEED),
    }
}
